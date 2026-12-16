package domain

import "errors"

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrForbidden       = errors.New("forbidden")
	ErrUnauthorized    = errors.New("unauthorized")
	ErrPolicyViolation = errors.New("policy violation")
	ErrProxyLoad       = errors.New("proxy load failed")
	ErrStatePersist    = errors.New("state persist failed")
	ErrBadRequest      = errors.New("bad request")
)
