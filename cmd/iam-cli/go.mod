module github.com/imohiyoko/iam/cmd/iam-cli

go 1.27.5

require (
	github.com/imohiyoko/iam v0.0.0
	github.com/zalando/go-keyring v0.2.9
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
)

require (
	github.com/danieljoos/wincred v1.2.3 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
)

replace github.com/imohiyoko/iam => ../..
