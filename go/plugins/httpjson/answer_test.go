package httpjson

import (
	"net"
	"testing"
	"time"
)

func TestAnswerWithNoHead(t *testing.T) {
	limit := client.Timeout
	client.Timeout = 50 * time.Millisecond
	defer func() { client.Timeout = limit }()

	for _, row := range []struct{ answer, says, why string }{
		{"HTTP/1.1 tok OK\r\n\r\n", "sekreto: malformed response from ", ""},
		{"tok\r\n", "sekreto: malformed response from ", ""},
		{"HTTP/1.1 2", "sekreto: cannot reach ", ": context deadline exceeded"},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if nil != err {
			t.Fatal(err)
		}

		go func(answer string) {
			sock, err := listener.Accept()
			if nil != err {
				return
			}
			defer sock.Close()
			sock.Read(make([]byte, 4096))
			sock.Write([]byte(answer))
			sock.Read(make([]byte, 1))
		}(row.answer)

		address := "http://" + listener.Addr().String() + "/v1"
		want := row.says + address + row.why

		_, _, err = Call("GET", address+"?name=api.token", nil, "", nil)
		if nil == err || want != err.Error() {
			t.Errorf("%q: want %q, got %v", row.answer, want, err)
		}
		listener.Close()
	}
}
