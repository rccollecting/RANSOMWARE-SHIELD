// Command vulnmod is a CI self-test fixture. It deliberately depends on a
// vulnerable version of golang.org/x/text (GO-2021-0113 / CVE-2021-38561,
// fixed in v0.3.7) and calls the affected symbol, so govulncheck MUST fail.
// It lives outside go.work and is never built or shipped.
package main

import (
	"fmt"

	"golang.org/x/text/language"
)

func main() {
	tags, _, err := language.ParseAcceptLanguage("en-US,es;q=0.8")
	fmt.Println(tags, err)
}
