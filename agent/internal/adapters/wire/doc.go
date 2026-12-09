// Package wire holds the contract tests between the agent domain and the
// generated OpenAPI types in contracts/gen/go. The domain cannot import
// generated code, so it keeps its own copy of the wire shapes; these tests
// fail when the two drift apart.
package wire
