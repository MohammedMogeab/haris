module example.com/echo

go 1.22

require (
	github.com/a/b v1.0.0+echo.1
	github.com/c/d v1.2.3+echo.2.x
	github.com/e/f v1.2+meta
)

retract v0.9.0+echo.1
