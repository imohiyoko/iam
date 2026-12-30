module github.com/imohiyoko/iam/adapters/storage/postgres

go 1.27.5

require (
	github.com/imohiyoko/iam v0.0.0
	github.com/jackc/pgx/v5 v5.11.0
	github.com/pressly/goose/v3 v3.29.0
)

require (
	github.com/google/uuid v1.6.0 // indirect
	github.com/imohiyoko/imohiyoko-go v0.0.0-20261230023824-72f88e522b98 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	github.com/mfridman/interpolate v0.0.2 // indirect
	github.com/sethvargo/go-retry v0.5.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	modernc.org/sqlite v1.61.0 // indirect
)

replace github.com/imohiyoko/iam => ../../..
