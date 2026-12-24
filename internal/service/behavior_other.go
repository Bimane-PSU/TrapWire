//go:build !windows

package service

import "context"

func (s *server) watchBehavior(context.Context) {}
