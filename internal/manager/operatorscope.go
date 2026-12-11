// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package manager

import (
	"net/http"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/auth"
)

// permitsContainer enforces the token's containers claim on an operator route
// that names a container: every image the name stands for on this host (the
// one it runs, a load of it on its way, else its persisted entry) must be one
// the claim lets the token run (auth.AuthResult.IsTargetPermitted). A token
// without the claim is permitted, as before. On refusal it writes the 403 and
// returns false.
func (s *Server) permitsContainer(w http.ResponseWriter, result *auth.AuthResult, name string) bool {
	return s.permitsTarget(w, result, name, false)
}

// permitsReplacing is permitsContainer for a load, which names the container
// it creates or replaces: whatever already stands under the name must be
// permitted, while a new name needs nothing more than the image check the load
// makes itself.
func (s *Server) permitsReplacing(w http.ResponseWriter, result *auth.AuthResult, name string) bool {
	return s.permitsTarget(w, result, name, true)
}

func (s *Server) permitsTarget(w http.ResponseWriter, result *auth.AuthResult, name string, newNameOK bool) bool {
	if result.Containers == nil {
		return true
	}
	images, err := s.containerImages(name)
	if err == nil && ((newNameOK && len(images) == 0) || result.IsTargetPermitted(name, images)) {
		return true
	}
	s.log.Warn("operator route on a container not permitted by token policy",
		zap.String("name", name),
		zap.Strings("images", images),
		zap.String("subject", result.Subject),
		zap.Error(err))
	s.jsonError(w, http.StatusForbidden, "container not permitted by token policy")
	return false
}

// containerImages is what the name stands for on this host: the launcher's
// running and loading images, or, when it has neither, the image of the
// name's persisted entry (an app whose replay failed, say). An unreadable
// registry is an error, so a claim is never judged on half the picture.
func (s *Server) containerImages(name string) ([]string, error) {
	if images := s.launcher.ImagesOf(name); len(images) > 0 {
		return images, nil
	}
	entries, err := s.registry.List()
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Name == name && e.Image != "" {
			return []string{e.Image}, nil
		}
	}
	return nil, nil
}
