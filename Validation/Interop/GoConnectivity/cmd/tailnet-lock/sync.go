package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"reflect"
	"sync"

	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/tstest/tkatest"
	"tailscale.com/types/key"
)

// lockServer adds /machine/tka/sync/send to testcontrol, which serves the other
// lock requests. The pinned Go tree has the handler but testcontrol neither
// routes to it nor exports its lock storage, so this reads two private fields.
type lockServer struct {
	storage tka.CompactableChonk

	mu       sync.Mutex
	received map[key.NodePublic]int // updates that each node sent
}

// private returns a field of testcontrol.Server. It panics if a new pin changes
// the field's name or type.
func private[T any](control *testcontrol.Server, name string) T {
	field := reflect.ValueOf(control).Elem().FieldByName(name)
	return reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem().Interface().(T)
}

// newLockServer needs a control server that has served a request.
func newLockServer(control *testcontrol.Server) *lockServer {
	s := &lockServer{received: map[key.NodePublic]int{}}
	private[*http.ServeMux](control, "mux").HandleFunc("/machine/tka/sync/send", s.serveSend)
	return s
}

func (s *lockServer) serveSend(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var request tailcfg.TKASyncSendRequest
	if err := json.Unmarshal(body, &request); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.storage == nil {
		http.Error(w, "the tailnet is not locked", http.StatusBadRequest)
		return
	}
	authority, err := tka.Open(s.storage)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err := tkatest.HandleTKASyncSend(w, r, authority, s.storage); err != nil {
		log.Printf("sync/send: %v", err)
		return
	}
	s.received[request.NodeKey] += len(request.MissingAUMs)
	if err := s.dropInactive(); err != nil {
		log.Printf("dropping the losing branch: %v", err)
	}
}

func (s *lockServer) sentBy(node key.NodePublic) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.received[node]
}

func (s *lockServer) head() (tka.AUMHash, error) {
	authority, err := tka.Open(s.storage)
	if err != nil {
		return tka.AUMHash{}, err
	}
	return authority.Head(), nil
}

// dropInactive removes the branches that lost: testcontrol tells nodes about the
// lock only while its storage has a single head.
func (s *lockServer) dropInactive() error {
	head, err := s.head()
	if err != nil {
		return err
	}
	active := map[tka.AUMHash]bool{}
	for hash := head; ; {
		active[hash] = true
		update, err := s.storage.AUM(hash)
		if err != nil {
			return err
		}
		parent, ok := update.Parent()
		if !ok {
			break
		}
		hash = parent
	}
	all, err := s.storage.AllAUMs()
	if err != nil {
		return err
	}
	var losing []tka.AUMHash
	for _, hash := range all {
		if !active[hash] {
			losing = append(losing, hash)
		}
	}
	return s.storage.PurgeAUMs(losing)
}

// fork makes control forget every update after the first and hold one that
// signer made instead. Each side then has updates that the other lacks.
func (s *lockServer) fork(signer key.TLPrivate, added tka.Key) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.storage.AllAUMs()
	if err != nil {
		return err
	}
	var genesis *tka.AUM
	var later []tka.AUMHash
	for _, hash := range all {
		update, err := s.storage.AUM(hash)
		if err != nil {
			return err
		}
		if _, ok := update.Parent(); ok {
			later = append(later, hash)
		} else {
			genesis = &update
		}
	}
	if genesis == nil {
		return errors.New("control has no first update")
	}
	scratch := tka.ChonkMem()
	authority, err := tka.Bootstrap(scratch, *genesis)
	if err != nil {
		return err
	}
	builder := authority.NewUpdater(signer)
	if err := builder.AddKey(added); err != nil {
		return err
	}
	updates, err := builder.Finalize(scratch)
	if err != nil {
		return err
	}
	if err := s.storage.PurgeAUMs(later); err != nil {
		return err
	}
	if err := s.storage.CommitVerifiedAUMs(updates); err != nil {
		return err
	}
	s.received = map[key.NodePublic]int{}
	head, err := s.head()
	if err == nil && head != updates[len(updates)-1].Hash() {
		err = fmt.Errorf("control's head is %v after the fork", head)
	}
	return err
}
