module example.com/dotless

go 1.24

require evil v0.0.0

require (
	golang.org/x/sys v0.1.0 // indirect
	worse v0.0.0
)

replace evil => ./evil
