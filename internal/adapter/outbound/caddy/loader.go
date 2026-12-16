package caddy

import (
	"sync"

	caddyv2 "github.com/caddyserver/caddy/v2"
)

type Loader struct {
	mu sync.Mutex
}

func NewLoader() *Loader {
	return &Loader{}
}

func (l *Loader) Load(cfgJSON []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return caddyv2.Load(cfgJSON, true)
}

func (l *Loader) Stop() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return caddyv2.Stop()
}
