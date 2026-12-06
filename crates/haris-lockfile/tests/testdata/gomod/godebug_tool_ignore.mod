module example.com/gti

go 1.24

godebug default=go1.21
godebug (
	panicnil=1
)
tool golang.org/x/tools/cmd/stringer
ignore ./node_modules

require github.com/a/b v1.0.0
