module example.com/ret

go 1.22

retract v1.0.0
retract [v1.1.0, v1.2.0] // broken
retract (
	v1.3.0
	[v1.4.0, v1.5.0]
)

require github.com/a/b v1.0.0
