module github.com/imohiyoko/iam/adapters/keystore/gcpkms

go 1.27.5

require (
	github.com/imohiyoko/iam v0.0.0
	golang.org/x/oauth2 v0.37.0
)

require (
	cloud.google.com/go/compute/metadata v0.3.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
)

replace github.com/imohiyoko/iam => ../../..
