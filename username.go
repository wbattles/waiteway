package main

import (
	"fmt"
	"strings"
)

func normalizeUsername(username string) (string, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return "", fmt.Errorf("username is required")
	}
	if len(username) > 15 {
		return "", fmt.Errorf("username must be 15 characters or less")
	}
	for _, r := range username {
		if !isUsernameRune(r) {
			return "", fmt.Errorf("username may only contain letters, digits, '.', '_' and '-'")
		}
	}
	return username, nil
}

func isUsernameRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == '.', r == '_', r == '-':
		return true
	default:
		return false
	}
}
