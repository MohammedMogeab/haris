module example.com/r

go 1.22

require (
	github.com/a/b v1.0.0
	github.com/c/d v1.1.0
	github.com/e/f v1.2.0 // indirect
	github.com/g/h v0.1.0
)

replace github.com/a/b => github.com/fork/b v1.0.1
replace github.com/c/d v1.0.0 => github.com/fork/d v1.0.5
replace github.com/e/f v1.2.0 => github.com/fork/f v1.2.9
replace github.com/g/h => ../local/h
replace github.com/not/required v1.0.0 => github.com/x/y v1.0.0
