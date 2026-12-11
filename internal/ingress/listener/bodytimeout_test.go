package listener_test

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress/listener"
)

const bodyTimeout = 200 * time.Millisecond

// readingServer reports the result of reading each request body.
func readingServer(t *testing.T) (*httptest.Server, <-chan error) {
	t.Helper()
	results := make(chan error, 1)
	srv := httptest.NewServer(listener.LimitBodyTime(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		results <- err
	}), bodyTimeout))
	t.Cleanup(srv.Close)
	return srv, results
}

func startPost(t *testing.T, srv *httptest.Server, length, sent string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: "+length+"\r\n\r\n"+sent); err != nil {
		t.Fatalf("write: %v", err)
	}
	return conn
}

func awaitRead(t *testing.T, results <-chan error) error {
	t.Helper()
	select {
	case err := <-results:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("body read never ended")
		return nil
	}
}

func TestLimitBodyTimeEndsAStalledBody(t *testing.T) {
	srv, results := readingServer(t)
	startPost(t, srv, "100", "abc")
	if err := awaitRead(t, results); err == nil {
		t.Fatal("stalled body was read without error")
	}
}

// A byte now and then never pauses for the whole timeout, but is far below the minimum rate.
func TestLimitBodyTimeEndsATrickledBody(t *testing.T) {
	srv, results := readingServer(t)
	conn := startPost(t, srv, "100000", "")
	tick := time.NewTicker(bodyTimeout / 4)
	defer tick.Stop()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case err := <-results:
			if err == nil {
				t.Fatal("trickled body was read without error")
			}
			return
		case <-tick.C:
			_, _ = conn.Write([]byte("a")) // fails once the server hangs up
		case <-deadline:
			t.Fatal("trickled body was never cut off")
		}
	}
}

// A handler that answers without reading must not leave the server waiting for the rest.
func TestLimitBodyTimeEndsAnUnreadBody(t *testing.T) {
	srv := httptest.NewServer(listener.LimitBodyTime(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}), bodyTimeout))
	t.Cleanup(srv.Close)
	conn := startPost(t, srv, "100", "abc")
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, nil)
	if err != nil || res.StatusCode != http.StatusForbidden {
		t.Fatalf("response = %v %v, want 403", res, err)
	}
	_ = res.Body.Close()
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("connection still open: %v", err)
	}
}

// Once the body has arrived the answer may take as long as it likes, on HTTP/1 and HTTP/2.
func TestLimitBodyTimeLeavesASlowAnswerAlone(t *testing.T) {
	handler := listener.LimitBodyTime(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		_, _ = r.Body.Read(make([]byte, 1)) // reading again after the end is harmless
		select {
		case <-r.Context().Done():
			t.Errorf("request cancelled while answering: %v", r.Context().Err())
		case <-time.After(3 * bodyTimeout):
		}
		if err != nil {
			t.Errorf("read: %v", err)
		}
		_, _ = w.Write(got)
	}), bodyTimeout)
	for _, http2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(handler)
		srv.EnableHTTP2 = http2
		srv.StartTLS()
		res, err := srv.Client().Post(srv.URL, "text/plain", strings.NewReader("hello"))
		if err != nil {
			t.Fatalf("http2=%v: post: %v", http2, err)
		}
		got, err := io.ReadAll(res.Body)
		if err != nil || string(got) != "hello" {
			t.Errorf("http2=%v: answer = %q %v", http2, got, err)
		}
		_ = res.Body.Close()
		srv.Close()
	}
}

func TestLimitBodyTimeEndsAStalledHTTP2Body(t *testing.T) {
	results := make(chan error, 1)
	srv := httptest.NewUnstartedServer(listener.LimitBodyTime(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		results <- err
	}), bodyTimeout))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	body, stalled := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if res, err := srv.Client().Post(srv.URL, "text/plain", body); err == nil {
			_ = res.Body.Close()
		}
	}()
	err := awaitRead(t, results)
	_ = stalled.Close()
	<-done
	if err == nil {
		t.Fatal("stalled body was read without error")
	}
}

// A site that is slow to take an upload is not the client stalling.
func TestLimitBodyTimeAllowsALargeUploadToASlowSite(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-time.After(3 * bodyTimeout)
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
		}
		_, _ = io.WriteString(w, strconv.FormatInt(n, 10))
	}))
	t.Cleanup(site.Close)
	target, err := url.Parse(site.URL)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	forward := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) }}
	upload := bytes.Repeat([]byte("a"), 32<<20)
	for _, http2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(listener.LimitBodyTime(forward, bodyTimeout))
		srv.EnableHTTP2 = http2
		srv.StartTLS()
		res, err := srv.Client().Post(srv.URL, "application/octet-stream", bytes.NewReader(upload))
		if err != nil {
			t.Fatalf("http2=%v: post: %v", http2, err)
		}
		got, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != http.StatusOK || string(got) != strconv.Itoa(len(upload)) {
			t.Errorf("http2=%v: %d %q %v, want the whole upload", http2, res.StatusCode, got, err)
		}
		_ = res.Body.Close()
		srv.Close()
	}
}
