package engine

import (
	"context"
	"net/http"
)

// ResponseObserver is an optional hook the inline reverse proxy calls when an origin's response
// arrives, before its headers go to the client. It never sees a response Aegis made itself (a
// challenge, a block, a 502 when the origin is down), and forward-auth mode never calls it: there
// the origin answers the client directly. It does not read the body. It may delete headers meant
// only for Aegis (they then never reach the client); it must be fast, safe for concurrent use, and
// must not keep header after it returns. meta and dec are the request's and its decision's.
type ResponseObserver interface {
	ObserveResponse(ctx context.Context, meta RequestMeta, dec Decision, status int, header http.Header)
}

// TrailerObserver is an optional addition to a ResponseObserver: it is called once when an origin's
// response body has been read to its end and the response carries trailers (fields an origin sends
// after a streamed body, such as a count it only knows at the end). A trailer it deletes never
// reaches the client. It is not called when the client goes away first, on a protocol upgrade, or
// when a hop in front of Aegis dropped the trailers.
type TrailerObserver interface {
	ObserveTrailer(ctx context.Context, meta RequestMeta, dec Decision, trailer http.Header)
}
