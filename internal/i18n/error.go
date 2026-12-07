package i18n

import (
	"errors"
	"maps"
	"sync"
)

// Error holds a catalog key and its parameters. Error() renders it in English.
type Error struct {
	Key    string
	Params map[string]any
}

// Errorf returns an error that can be rendered in any catalog's language.
func Errorf(key string, params map[string]any) error {
	return &Error{Key: key, Params: params}
}

var english = sync.OnceValue(func() *Catalog {
	cat, err := Load("en")
	if err != nil {
		panic(err)
	}
	return cat
})

func (e *Error) Error() string { return english().Text(e.Key, e.Params) }

// Unwrap preserves the cause when a diagnostic includes an {error} parameter.
func (e *Error) Unwrap() error {
	cause, _ := e.Params["error"].(error)
	return cause
}

// Text renders a catalog error in cat's language, including through a wrapper.
func Text(cat *Catalog, err error) string {
	var e *Error
	if errors.As(err, &e) {
		params := e.Params
		if cause := e.Unwrap(); cause != nil {
			params = maps.Clone(params)
			params["error"] = Text(cat, cause)
		}
		return cat.Text(e.Key, params)
	}
	return err.Error()
}
