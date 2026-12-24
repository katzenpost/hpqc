module github.com/katzenpost/hpqc

go 1.26.2

require (
	codeberg.org/vula/highctidh v1.0.2026101300
	filippo.io/edwards25519 v1.2.0
	filippo.io/mlkem768 v0.0.0-20260214141301-2e7bebc7d88d
	github.com/agl/gcmsiv v0.0.0-20190418185415-e8dcd2f151dc
	github.com/fxamacker/cbor/v2 v2.9.1
	github.com/katzenpost/chacha20 v0.0.1
	github.com/katzenpost/chacha20poly1305 v0.0.1
	github.com/katzenpost/circl v1.3.8-0.20260413165442-e2d217fd59f5
	github.com/katzenpost/sntrup4591761 v0.0.0-20231024131303-8755eb1986b8
	github.com/katzenpost/sphincsplus v0.0.2
	github.com/stretchr/testify v1.8.4
	gitlab.com/elixxir/crypto v0.0.12
	gitlab.com/xx_network/crypto v0.0.6
	golang.org/x/crypto v0.51.0
)

require github.com/katzenpost/falcon v0.1.0

require github.com/katzenpost/sntrup761 v0.0.1

require github.com/katzenpost/go-hqc v0.1.2-0.20261217204723-1df90a7ebfa1

require github.com/katzenpost/go-frodokem v0.0.0-20261217205450-d4d88b3f4f9a

require (
	filippo.io/mldsa v0.0.0-20260215214346-43d0283efc3e
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/mattn/go-pointer v0.0.1 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	github.com/spf13/jwalterweatherman v1.1.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/sys v0.44.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace github.com/katzenpost/sphincsplus => github.com/gabrix73/sphincsplus v0.0.3-0.20261224144012-06a803200058
