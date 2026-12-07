module github.com/pipiobjo/opnsense-api-spec/test/consumer-go

go 1.26.0

// v1.9 is the first with runtime.JSONUnmarshal, which oapi-codegen 2.9
// generates; it requires Go 1.26
require github.com/oapi-codegen/runtime v1.9.1

require (
	github.com/apapsch/go-jsonmerge/v2 v2.0.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
)
