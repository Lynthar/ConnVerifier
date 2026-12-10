package stability

import (
	"os"
	"testing"
	"time"
)

// Times render in the local zone; the expected texts are written in UTC.
func TestMain(m *testing.M) {
	time.Local = time.UTC
	os.Exit(m.Run())
}
