module example.com/service

go 1.16

require (
	google.golang.org/grpc v1.56.2
	github.com/pkg/errors v0.9.1
)

replace github.com/pkg/errors => ../errors
