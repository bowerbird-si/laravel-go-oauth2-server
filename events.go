package oauth2server

import (
	"net/http"
	"sort"
	"sync"
)

// Event name constants matching League\OAuth2\Server\RequestEvent.
const (
	EventClientAuthenticationFailed = "client.authentication.failed"
	EventUserAuthenticationFailed   = "user.authentication.failed"
	EventRefreshTokenClientFailed   = "refresh_token.client.failed"
	EventRefreshTokenIssued         = "refresh_token.issued"
	EventAccessTokenIssued          = "access_token.issued"
)

// Listener priorities matching league/event's ListenerPriority.
const (
	ListenerPriorityHigh   = 100
	ListenerPriorityNormal = 0
	ListenerPriorityLow    = -100
)

// Event is an authorization server lifecycle event.
//
// PHP equivalent: League\OAuth2\Server\EventEmitting\AbstractEvent.
type Event interface {
	Name() string
	Request() *http.Request
}

// RequestEvent is emitted on authentication failures and token lifecycle events.
//
// PHP equivalent: League\OAuth2\Server\RequestEvent.
type RequestEvent struct {
	name    string
	request *http.Request
}

// NewRequestEvent constructs a RequestEvent.
func NewRequestEvent(name string, req *http.Request) *RequestEvent {
	return &RequestEvent{name: name, request: req}
}

// Name returns the event name.
func (e *RequestEvent) Name() string { return e.name }

// Request returns the HTTP request associated with the event.
func (e *RequestEvent) Request() *http.Request { return e.request }

// RequestAccessTokenEvent is emitted when an access token is issued.
//
// PHP equivalent: League\OAuth2\Server\RequestAccessTokenEvent.
type RequestAccessTokenEvent struct {
	RequestEvent
	accessToken AccessToken
}

// NewRequestAccessTokenEvent constructs a RequestAccessTokenEvent.
func NewRequestAccessTokenEvent(name string, req *http.Request, token AccessToken) *RequestAccessTokenEvent {
	return &RequestAccessTokenEvent{
		RequestEvent: RequestEvent{name: name, request: req},
		accessToken:  token,
	}
}

// AccessToken returns the newly issued access token entity.
func (e *RequestAccessTokenEvent) AccessToken() AccessToken { return e.accessToken }

// RequestRefreshTokenEvent is emitted when a refresh token is issued.
//
// PHP equivalent: League\OAuth2\Server\RequestRefreshTokenEvent.
type RequestRefreshTokenEvent struct {
	RequestEvent
	refreshToken RefreshToken
}

// NewRequestRefreshTokenEvent constructs a RequestRefreshTokenEvent.
func NewRequestRefreshTokenEvent(name string, req *http.Request, token RefreshToken) *RequestRefreshTokenEvent {
	return &RequestRefreshTokenEvent{
		RequestEvent: RequestEvent{name: name, request: req},
		refreshToken: token,
	}
}

// RefreshToken returns the newly issued refresh token entity.
func (e *RequestRefreshTokenEvent) RefreshToken() RefreshToken { return e.refreshToken }

// EventListener handles an emitted Event.
type EventListener func(Event)

type prioritizedListener struct {
	priority int
	seq      uint64
	fn       EventListener
}

// EventEmitter dispatches OAuth server events to registered listeners in priority order.
//
// PHP equivalent: League\OAuth2\Server\EventEmitting\EventEmitter.
type EventEmitter struct {
	mu        sync.RWMutex
	seq       uint64
	listeners map[string][]prioritizedListener
}

// NewEventEmitter creates a new EventEmitter.
func NewEventEmitter() *EventEmitter {
	return &EventEmitter{
		listeners: make(map[string][]prioritizedListener),
	}
}

// AddListener registers fn for event. Higher priorities run first; equal priorities
// preserve registration order.
//
// PHP equivalent: EventEmitter::addListener.
func (e *EventEmitter) AddListener(event string, fn EventListener, priority ...int) *EventEmitter {
	if e == nil || fn == nil {
		return e
	}
	prio := ListenerPriorityNormal
	if len(priority) > 0 {
		prio = priority[0]
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.listeners == nil {
		e.listeners = make(map[string][]prioritizedListener)
	}
	e.seq++
	list := append(e.listeners[event], prioritizedListener{
		priority: prio,
		seq:      e.seq,
		fn:       fn,
	})
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].priority != list[j].priority {
			return list[i].priority > list[j].priority
		}
		return list[i].seq < list[j].seq
	})
	e.listeners[event] = list
	return e
}

// Emit delivers event to all listeners subscribed to event.Name().
//
// PHP equivalent: EventEmitter::emit.
func (e *EventEmitter) Emit(event Event) {
	if e == nil || event == nil {
		return
	}
	e.mu.RLock()
	list := make([]prioritizedListener, len(e.listeners[event.Name()]))
	copy(list, e.listeners[event.Name()])
	e.mu.RUnlock()

	for _, l := range list {
		l.fn(event)
	}
}

// EventRefreshTokenReused identifies a repeated presentation after rotation.
const EventRefreshTokenReused = "refresh_token.reused"

// RefreshTokenReuseEvent carries token, user and client identifiers.
type RefreshTokenReuseEvent struct {
	RequestEvent
	TokenID, UserID, ClientID string
}
