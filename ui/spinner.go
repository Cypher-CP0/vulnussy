package ui

import (
	"fmt"
	"time"
)

// Spinner shows an animated spinner while work is in progress.
type Spinner struct {
	frames  []string
	message string
	stop    chan struct{}
	done    chan struct{}
}

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// NewSpinner creates a spinner with a message.
func NewSpinner(message string) *Spinner {
	return &Spinner{
		frames:  spinnerFrames,
		message: message,
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
}

// Start begins spinning in a goroutine.
func (s *Spinner) Start() {
	go func() {
		defer close(s.done)
		i := 0
		for {
			select {
			case <-s.stop:
				// clear the spinner line
				fmt.Printf("\r\033[K")
				return
			default:
				Blue.Printf("\r  %s ", s.frames[i%len(s.frames)])
				Dim.Printf("%s", s.message)
				time.Sleep(80 * time.Millisecond)
				i++
			}
		}
	}()
}

// Stop stops the spinner and clears the line.
func (s *Spinner) Stop() {
	close(s.stop)
	<-s.done
}

// UpdateMessage changes the spinner message while running.
func (s *Spinner) UpdateMessage(msg string) {
	s.message = msg
}