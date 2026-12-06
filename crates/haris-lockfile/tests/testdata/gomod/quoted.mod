module "example.com/quoted"

go 1.22

require "github.com/a/b" "v1.0.0"
require `github.com/c/d` v1.0.0
