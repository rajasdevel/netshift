package engine

import (
	"errors"

	"github.com/rajasdevel/netshift/internal/store"
)

// record stamps r with the time and identity and appends it to the profile's
// history. Previews (Apply false) record nothing.
func (e *Engine) record(r store.HistoryRecord) error {
	if !e.Apply {
		return nil
	}
	r.At = e.now()
	if r.Identity == "" {
		r.Identity = e.Config.Identity
	}
	var err error
	switch {
	case e.History != nil:
		err = e.History(r)
	case e.StatePath == "":
		err = errors.New("history requires a state path")
	default:
		err = store.AppendHistory(store.HistoryPath(e.StatePath), r)
	}
	if err != nil && e.pass != nil {
		e.pass.writeFailed = true
	}
	return err
}
