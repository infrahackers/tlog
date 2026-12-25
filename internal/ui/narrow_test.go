package ui

import (
	"fmt"
	"testing"
	"time"
)

// drawn draws the screen, and tells what went wrong if it panics. A View that doesn't return ends the tests at once:
// a drawing that never ends usually keeps taking memory.
func drawn(m *Model, what string) (problem string) {
	done := make(chan string, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Sprint(r)
			}
		}()
		_ = m.View()
		done <- ""
	}()
	select {
	case problem = <-done:
		return problem
	case <-time.After(10 * time.Second):
		panic(what + ": the screen isn't drawn within 10 seconds")
	}
}

// Every screen is drawn in every small window, also one too small for it, without falling over or hanging.
func TestNarrowWindows(t *testing.T) {
	t.Parallel()
	screens := []struct {
		name string
		keys []string
	}{
		{"requests", nil}, {"details", []string{"enter"}}, {"details as logged", []string{"enter", "r"}},
		{"summary", []string{"s"}}, {"groups", []string{"g"}}, {"patterns", []string{"p"}}, {"help", []string{"?"}},
		{"filter menu", []string{"f"}}, {"filter field", []string{"f", "down", "down", "enter"}},
		{"filter typed", []string{"f", "s", "t", "a"}},
	}
	for _, s := range screens {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			m, _ := browserOn(t, "", writeDemo)
			press(m, s.keys...)
			if s.name == "details as logged" && (m.details == nil || !m.details.raw) {
				t.Fatal("the details aren't shown as logged")
			}
			for width := range 31 {
				for _, height := range []int{0, 1, 3, 6, 10, 30} {
					what := fmt.Sprintf("%s at %dx%d", s.name, width, height)
					func() {
						defer func() {
							if r := recover(); r != nil {
								t.Errorf("%s: resizing panics: %v", what, r)
							}
						}()
						resize(m, width, height)
					}()
					if problem := drawn(m, what); problem != "" {
						t.Errorf("%s: %s", what, problem)
					}
				}
			}
		})
	}
}
