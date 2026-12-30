//go:build linux

package libbok

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/slackhq/nebula/util"
)

// The codes of Check, also of Names. Their meaning is part of the interface.
const (
	codeConfig      = "config"
	codeKeys        = "keys"
	codeCA          = "ca"
	codeCert        = "cert"
	codeKey         = "key"
	codeExpired     = "cert_expired"
	codeNotYetValid = "cert_not_yet_valid"
	codeInternal    = "internal"

	codeNoNames = "no_names" // only of Names
)

// codedError tells which part of the arguments an error is about.
type codedError struct {
	code string
	err  error
}

func (e *codedError) Error() string { return describe(e.err) }

// coded returns nil if err is nil.
func coded(code string, err error) error {
	if err == nil {
		return nil
	}
	return &codedError{code, err}
}

func codeOf(err error) string {
	var c *codedError
	if errors.As(err, &c) {
		return c.code
	}
	return codeInternal
}

// describe returns the text of an error. Nebula's own text for its errors with fields
// contains the fields in the notation of Go, also if there are none.
func describe(err error) string {
	e, ok := err.(*util.ContextualError)
	if !ok {
		return err.Error()
	}
	text := e.Context
	if len(e.Fields) > 0 {
		// Unlike a map, JSON has the same order each time.
		if fields, err := json.Marshal(e.Fields); err == nil {
			text += " " + string(fields)
		} else {
			text += fmt.Sprintf(" %v", e.Fields)
		}
	}
	if e.RealError != nil {
		text += ": " + describe(e.RealError)
	}
	return text
}

// failure is the result of a function that returns JSON and has failed.
func failure(code, text string) string {
	return toJSON(struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}{code, clean(text)})
}

// toJSON returns one line. Only types of this package are passed to it, and none of them
// can cause an error.
func toJSON(v any) string {
	text, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(text)
}
