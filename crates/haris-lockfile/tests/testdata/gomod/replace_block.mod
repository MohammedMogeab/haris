module example.com/rb

go 1.22

require github.com/a/b v1.0.0

replace (
	github.com/a/b v1.0.0 => github.com/z/b v2.0.0+incompatible
)
