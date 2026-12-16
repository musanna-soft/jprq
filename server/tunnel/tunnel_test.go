package tunnel

import (
	"net"
	"testing"
	"time"
)

// One visitor who stops reading used to freeze the tunnel for everybody else.
func TestDispatchData_StuckVisitorIsCutOff(t *testing.T) {
	writeTimeout = 50 * time.Millisecond
	tn := newTunnel("demo.test.local", nil, 4)
	visitor, srv := net.Pipe() // an unread pipe blocks on the first byte
	defer visitor.Close()
	id := tn.registerStream(srv)

	start := time.Now()
	if err := tn.DispatchData(id, []byte("data")); err == nil {
		t.Fatal("nobody is reading, the write cannot succeed")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("blocked for %s", took)
	}

	_ = visitor.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := visitor.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Errorf("the connection should be closed, got %v", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
