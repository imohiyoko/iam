module github.com/imohiyoko/iam/adapters/ephemeral/redis

go 1.27.3

require (
	github.com/imohiyoko/iam v0.0.0
	github.com/redis/go-redis/v9 v9.22.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/imohiyoko/imohiyoko-go v0.0.0-20261227082813-026a1849c0e3 // indirect
	go.uber.org/atomic v1.11.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)

replace github.com/imohiyoko/iam => ../../..
