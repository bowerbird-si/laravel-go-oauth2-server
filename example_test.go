package oauth2server_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-oauth2-server"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(oauth2server.Version != "")
	// Output: true
}
