#!/usr/bin/env python3
"""Deterministic bounded link and TCP metadata for the isolated application harness.

This only handles test packets in a private namespace. Rate is shared per
direction, delay is one-way, and losses count payload packets per direction.
"""
import heapq
import json
import os
import struct
import time


class PacketLink:
    def __init__(self, args, tun, bridge):
        self.tun, self.bridge = tun, bridge
        self.delay = args.delay_ms / 1000
        self.rate = args.rate_mbps * 1_000_000 / 8
        self.capacity = args.queue_packets
        self.drop_every = args.drop_every
        self.queue = []
        self.serial = 0
        self.next_send = {'in': 0.0, 'out': 0.0}
        self.depth = {'in': 0, 'out': 0}
        self.data_count = {'in': 0, 'out': 0}
        self.counts = {'in': 0, 'out': 0, 'periodic_drops': 0, 'queue_drops': 0, 'max_depth': 0}
        self.origin = time.monotonic()
        self.workload = 'startup'
        self.trace = (args.output / 'tcp-packets.jsonl').open('w') if args.trace else None

    def record(self, direction, packet, event, now):
        version = packet[0] >> 4
        offset = (packet[0] & 15) * 4 if version == 4 else 40
        source, destination, sequence, ack = struct.unpack_from('!HHII', packet, offset)
        length = len(packet) - offset - (packet[offset + 12] >> 4) * 4
        if self.trace:
            self.trace.write(json.dumps({'us': round((now - self.origin) * 1e6),
                'workload': self.workload, 'direction': direction, 'event': event,
                'version': version, 'source': source, 'destination': destination,
                'sequence': sequence, 'ack': ack, 'flags': packet[offset + 13],
                'window': struct.unpack_from('!H', packet, offset + 14)[0],
                'length': length}, separators=(',', ':')) + '\n')
        return length

    def submit(self, direction, packet):
        now = time.monotonic()
        length = self.record(direction, packet, 'observed', now)
        self.counts[direction] += 1
        if length:
            self.data_count[direction] += 1
            if self.drop_every and self.data_count[direction] % self.drop_every == 0:
                self.counts['periodic_drops'] += 1
                self.record(direction, packet, 'periodic_drop', now)
                return
        if self.depth[direction] >= self.capacity:
            self.counts['queue_drops'] += 1
            self.record(direction, packet, 'queue_drop', now)
            return
        self.next_send[direction] = max(now, self.next_send[direction]) + (len(packet) / self.rate if self.rate else 0)
        self.serial += 1
        heapq.heappush(self.queue, (self.next_send[direction] + self.delay, self.serial, direction, packet))
        self.depth[direction] += 1
        self.counts['max_depth'] = max(self.counts['max_depth'], self.depth[direction])
        self.flush()

    def flush(self):
        now = time.monotonic()
        while self.queue and self.queue[0][0] <= now:
            _, _, direction, packet = heapq.heappop(self.queue)
            self.depth[direction] -= 1
            if direction == 'in':
                self.bridge.sendto(packet, ('127.0.0.1', 42614))
            else:
                os.write(self.tun, packet)
            self.record(direction, packet, 'delivered', now)

    def timeout(self):
        if not self.queue:
            return .001
        return min(.001, max(0, self.queue[0][0] - time.monotonic()))

    def close(self):
        if self.trace:
            self.trace.close()
