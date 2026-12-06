module example.com/iv

go 1.22

require (
	github.com/a/a v1.0.0 // indirect
	github.com/b/b v1.0.0 //indirect
	github.com/c/c v1.0.0 // indirect; needed by x
	github.com/d/d v1.0.0 // indirectly
	github.com/e/e v1.0.0 // something // indirect
	github.com/f/f v1.0.0 // indirect extra
)
