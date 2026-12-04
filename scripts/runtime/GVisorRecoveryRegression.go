package tcp

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Project-authored regression using the pinned sender and a manual clock.
func newSwiftTailscaleRecoverySender(t *testing.T, factory stack.TransportProtocolFactory) (*sender, *faketime.ManualClock) {
	t.Helper()
	clock := faketime.NewManualClock()
	clock.Advance(time.Second)
	st := stack.New(stack.Options{Clock: clock, NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{factory}})
	link := channel.New(128, 1500, "")
	must := func(err tcpip.Error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.CreateNIC(1, link))
	local := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	remote := tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	must(st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: local.WithPrefix()}, stack.AddressProperties{}))
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	ep, err := st.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	must(err)
	e := ep.(*Endpoint)
	route, err := st.FindRoute(1, local, remote, ipv4.ProtocolNumber, false)
	must(err)
	e.route = route
	e.ID = stack.TransportEndpointID{LocalAddress: local, RemoteAddress: remote, LocalPort: 1234, RemotePort: 80}
	e.SACKPermitted = true
	e.tcpRecovery = tcpip.TCPRACKLossDetection
	e.rcv = newReceiver(e, 9000, 65535, 0)
	e.setEndpointState(StateEstablished)
	initSender(e, 1000, 9000, 65535, 1000, 0)
	s := e.snd
	// Drive real callbacks explicitly; advancing time cannot race endpoint workers.
	for _, tm := range []*timer{&s.resendTimer, &s.reorderTimer, &s.probeTimer, &s.corkTimer} {
		tm.init(clock, func() {})
	}
	s.SndCwnd = 10
	s.Ssthresh = 100
	s.Outstanding = 10
	s.SndNxt = 11001
	s.RTTMeasureSeqNum = s.SndNxt
	s.rc.minRTT = time.Millisecond
	s.rtt.SRTT = time.Millisecond
	for i := 0; i < 10; i++ {
		seg := newOutgoingSegment(e.ID, clock, buffer.MakeWithData(make([]byte, 1000)), 0)
		seg.sequenceNumber = seqnum.Value(1001 + i*1000)
		seg.flags = header.TCPFlagAck
		seg.xmitCount = 1
		seg.xmitTime = clock.NowMonotonic()
		s.writeList.PushBack(seg)
	}
	e.sndQueueInfo.SndBufUsed = 10000
	t.Cleanup(func() {
		for _, tm := range []*timer{&s.resendTimer, &s.reorderTimer, &s.probeTimer, &s.corkTimer} {
			tm.cleanup()
		}
		for seg := s.writeList.Front(); seg != nil; seg = s.writeList.Front() {
			s.writeList.Remove(seg)
			seg.DecRef()
		}
		e.route.Release()
		link.Drain()
		st.Close()
		st.Wait()
	})
	return s, clock
}

func expireSwiftTailscaleRTO(t *testing.T, s *sender, clock *faketime.ManualClock) {
	t.Helper()
	s.resendTimer.enable(s.RTO)
	clock.Advance(s.RTO)
	if err := s.retransmitTimerExpired(); err != nil {
		t.Fatal(err)
	}
	if s.state != tcpip.RTORecovery || s.FastRecovery.Active || s.writeList.Front().xmitCount != 2 {
		t.Fatalf("invalid RTO setup: state=%v fast=%v", s.state, s.FastRecovery.Active)
	}
}

func TestSwiftTailscalePartialACKDuringRTO(t *testing.T) {
	withSwiftTailscaleControllers(t, testSwiftTailscalePartialACKDuringRTO)
}

func testSwiftTailscalePartialACKDuringRTO(t *testing.T, factory stack.TransportProtocolFactory) {
	s, clock := newSwiftTailscaleRecoverySender(t, factory)
	expireSwiftTailscaleRTO(t, s, clock)
	clock.Advance(time.Millisecond)
	ack := newOutgoingSegment(s.ep.ID, clock, buffer.Buffer{}, 0)
	defer ack.DecRef()
	ack.flags = header.TCPFlagAck
	ack.ackNumber = 2001
	ack.window = 65535
	s.handleRcvdSegment(ack)
	if s.state != tcpip.RTORecovery || s.FastRecovery.Active {
		t.Fatalf("partial ACK restarted fast recovery: state=%v fast=%v", s.state, s.FastRecovery.Active)
	}
	if s.writeList.Front().xmitCount != 2 {
		t.Fatal("partial ACK did not retransmit the next missing segment")
	}
	if s.SndUna != 2001 {
		t.Fatalf("ACK failed to advance: %d", s.SndUna)
	}
	for next := seqnum.Value(3001); next <= 11001; next += 1000 {
		if s.writeList.Front().xmitCount < 2 {
			t.Fatal("recovery stopped before retransmitting the next segment")
		}
		clock.Advance(time.Millisecond)
		ack.ackNumber = next
		ack.rcvdTime = clock.NowMonotonic()
		s.handleRcvdSegment(ack)
	}
	if s.SndUna != s.SndNxt || s.writeList.Front() != nil || s.state != tcpip.Open {
		t.Fatal("timeout recovery did not complete without another RTO")
	}
}

func TestSwiftTailscaleReorderTimerDuringRTO(t *testing.T) {
	withSwiftTailscaleControllers(t, testSwiftTailscaleReorderTimerDuringRTO)
}

func testSwiftTailscaleReorderTimerDuringRTO(t *testing.T, factory stack.TransportProtocolFactory) {
	s, clock := newSwiftTailscaleRecoverySender(t, factory)
	expireSwiftTailscaleRTO(t, s, clock)
	s.rc.XmitTime = clock.NowMonotonic()
	s.rc.EndSequence = s.SndNxt
	s.rc.RTT = time.Millisecond
	s.reorderTimer.enable(2 * time.Millisecond)
	clock.Advance(2 * time.Millisecond)
	before := s.writeList.Front().xmitCount
	if err := s.rc.reorderTimerExpired(); err != nil {
		t.Fatal(err)
	}
	if s.state != tcpip.RTORecovery || s.FastRecovery.Active {
		t.Fatalf("reorder timer restarted fast recovery: state=%v fast=%v", s.state, s.FastRecovery.Active)
	}
	if s.writeList.Front().xmitCount != before {
		t.Fatal("reorder timer retransmitted inside timeout recovery")
	}
}

func TestSwiftTailscaleReorderTimerOutsideRTO(t *testing.T) {
	withSwiftTailscaleControllers(t, testSwiftTailscaleReorderTimerOutsideRTO)
}

func testSwiftTailscaleReorderTimerOutsideRTO(t *testing.T, factory stack.TransportProtocolFactory) {
	s, clock := newSwiftTailscaleRecoverySender(t, factory)
	s.rc.XmitTime = clock.NowMonotonic()
	s.rc.EndSequence = s.SndNxt
	s.rc.RTT = time.Millisecond
	s.reorderTimer.enable(2 * time.Millisecond)
	clock.Advance(2 * time.Millisecond)
	if err := s.rc.reorderTimerExpired(); err != nil {
		t.Fatal(err)
	}
	if !s.FastRecovery.Active || s.state != tcpip.SACKRecovery {
		t.Fatal("ordinary RACK loss no longer starts recovery")
	}
	if s.writeList.Front().xmitCount < 2 {
		t.Fatal("ordinary RACK recovery did not retransmit")
	}
}

func withSwiftTailscaleControllers(t *testing.T, body func(*testing.T, stack.TransportProtocolFactory)) {
	t.Helper()
	for _, controller := range []struct {
		name    string
		factory stack.TransportProtocolFactory
	}{{"reno", NewProtocol}, {"cubic", NewProtocolCUBIC}} {
		t.Run(controller.name, func(t *testing.T) { body(t, controller.factory) })
	}
}
