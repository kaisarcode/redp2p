# Run an index

The index coordinates publication discovery, admission and connection
establishment. It also runs the authenticated private STUN service.
This guide configures native HTTPS. For reverse proxies, see
[deployment](deployment.md).

## Prepare the host

Choose a DNS name that resolves to your index host. Obtain a TLS server
certificate and matching private key for that name. The certificate
must be trusted by the peers through their system trust store or a
private CA file.

Allow incoming TCP on the signaling port and UDP on the advertised STUN
port. Both transports can use the same numeric port.

## Start native HTTPS

Replace the hostname and certificate paths in this example:

```sh
redp2p idx 0.0.0.0:9876 --url https://index.example.com:9876 --cert cert.pem --key key.pem
```

The index listens on TCP and UDP port 9876. The public URL supplies
the advertised hostname for STUN. Both listeners must open successfully
before `port=9876` is printed.

Peers use the authority `index.example.com:9876`:

```sh
redp2p pub web@index.example.com:9876 --tcp 8080
```

If the server certificate chains to a private CA, add `--ca ca.pem` to
publisher and consumer commands. Hostname verification still applies.

A local development index started with just `redp2p idx` opens HTTP
and private UDP on loopback with an assigned TCP port. It can serve
public discovery and challenges. To publish or consume, configure
native HTTPS or a trusted HTTPS terminator.

## Restrict publication

Without an admission password, ordinary publishers can claim available
identifiers within the configured capacity. A new registration cannot
replace an occupied ID.

Use a global password to restrict registration:

```sh
redp2p idx 0.0.0.0:9876 --url https://index.example.com:9876 --cert cert.pem --key key.pem --pass examplepassword
```

Replace `examplepassword` with a deployment-specific secret. Publishers
use `--pass` with the same credential. Consumers do not need this password.

Named VIP credentials can authorize specific IDs independently of the
global password, and reserved seats can preserve capacity for them.
See the [CLI reference](cli.md) for configuration and limits.

A registration password controls publication, not access to application
data. The published service remains responsible for consumer admission.

## Verify

Complete the [quickstart](quickstart.md) against the new authority.
Successful startup confirms local listener readiness. A successful
publication and application request also verify the signaling and peer
paths.

## Next step

Review [deployment](deployment.md) for public networking, separate UDP
addresses, external HTTPS and credential storage.
