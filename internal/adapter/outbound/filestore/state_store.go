package filestore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type StateStore struct {
	mu    sync.RWMutex
	path  string
	state domain.State
}

func NewStateStore(path string) (*StateStore, error) {
	if path == "" {
		return nil, errors.New("state path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}

	st := domain.NewEmptyState()
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read state file: %w", err)
		}
	} else if len(data) > 0 {
		if err := json.Unmarshal(data, &st); err != nil {
			return nil, fmt.Errorf("parse state file: %w", err)
		}
		if st.Sites == nil {
			st.Sites = make(map[string]domain.Site)
		}
		if st.Streams == nil {
			st.Streams = make(map[string]domain.Stream)
		}
		if st.Version == 0 {
			st.Version = 1
		}
	}

	return &StateStore{
		path:  path,
		state: st,
	}, nil
}

func (s *StateStore) Current() domain.State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Clone()
}

func (s *StateStore) Commit(next domain.State) error {
	if next.Version == 0 {
		next.Version = 1
	}
	if next.Sites == nil {
		next.Sites = make(map[string]domain.Site)
	}
	if next.Streams == nil {
		next.Streams = make(map[string]domain.Stream)
	}

	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	data = append(data, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := AtomicWriteFile(s.path, data, 0o600); err != nil {
		return err
	}
	s.state = next.Clone()
	return nil
}

func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false
	return nil
}
