package hap

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/brutella/hap/accessory"
)

func askPairings(t *testing.T, permission byte, body []byte) []byte {
	t.Helper()
	s, err := NewServer(NewMemStore(), accessory.New(accessory.Info{Name: "ABC"}, accessory.TypeOutlet))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"A", "B"} {
		if err := s.savePairing(Pairing{Name: name, PublicKey: []byte{7, 7}, Permission: PermissionAdmin}); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/pairings", bytes.NewReader(body))
	s.setSession(req.RemoteAddr, &session{Pairing: Pairing{Name: "A", Permission: permission}})
	w := httptest.NewRecorder()
	s.pairings(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	return w.Body.Bytes()
}

// A controller that lists the pairings names none of them.
var list = []byte{0x06, 1, M1, 0x00, 1, MethodListPairings}

func TestListPairings(t *testing.T) {
	got := askPairings(t, PermissionAdmin, list)
	first := []byte{0x01, 1, 'A', 0x03, 2, 7, 7, 0x0b, 1, PermissionAdmin}
	second := []byte{0x01, 1, 'B', 0x03, 2, 7, 7, 0x0b, 1, PermissionAdmin}
	start, between := []byte{0x06, 1, M2}, []byte{0, 0}
	one := bytes.Join([][]byte{start, first, between, second}, nil)
	other := bytes.Join([][]byte{start, second, between, first}, nil)
	if !bytes.Equal(got, one) && !bytes.Equal(got, other) {
		t.Fatalf("got % x", got)
	}
}

func TestListPairingsIsForAdmins(t *testing.T) {
	got := askPairings(t, PermissionUser, list)
	if want := []byte{0x06, 1, M2, 0x07, 1, TlvErrorAuthentication}; !bytes.Equal(got, want) {
		t.Fatalf("got % x", got)
	}
}
