package commands

import (
	"errors"
	"fmt"
	"io"
)

// boundedWriter limits the JSON scanner output handed to the desktop bridge.
type boundedWriter struct {
	writer   io.Writer
	max      int
	written  int
	exceeded bool
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if len(p) > w.max-w.written {
		w.exceeded = true
		return 0, errors.New("scan output limit exceeded")
	}
	n, err := w.writer.Write(p)
	w.written += n
	if err != nil {
		return n, fmt.Errorf("scan output: %w", err)
	}
	return n, nil
}
