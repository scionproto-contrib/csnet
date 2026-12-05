# Getting Started

This guide will help you get started using the csnet library in your C application. You can either follow this
step-by-step walkthrough or refer to the example programs in the `./examples` directory. The complete API documentation
is available [here](https://scionproto-contrib.github.io/csnet/scion_8h.html).

In this guide, we will show how to connect to the **locally running** test network in `./network/scion-testnet` that you
should have already set up. In case you want to connect to a different SCION network, you have to provide your own
`topology.json`.

> **Note**: Ensure that you have built and installed the csnet library and that a **local** SCION network is running, as
> described in the [main README](../README.md#building-and-installation).

### Including the Header

To use csnet in your C application, include the following public header:

```C
#include <scion/scion.h>
```

The topology, the paths, the path policies, SCMP, the path selectors and the timestamps have their own headers,
`scion/scion_topology.h`, `scion/scion_path.h`, `scion/scion_policy.h`, `scion/scion_scmp.h`, `scion/scion_selector.h`
and `scion/scion_timestamp.h`, which are included in the same way when they are needed.

### Creating the Topology and Network

In order for the library to be able to connect to the SCION network you first have to create a `scion_topology`:

```C
struct scion_topology *topology;
int ret = scion_topology_from_file(&topology, "path/to/your/topology.json");
```

The `topology.json` file should contain the topology information of your local AS. If you are running the local SCION
network (locally running test network in `./network/scion-testnet`) you can copy this file from
`./network/scion-testnet/topos/default/ASXXX_X_XXX/topology.json` where `XXX_X_XXX`
should be replaced with the AS number of the AS you want your application to be in. For example, the examples in
`./examples` all use the local AS `ASff00_0_112`. In case you want to connect to a different SCION network than the
local test network you have to
provide your own `topology.json`.

If the local AS offers the [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html), create
the topology with its URL instead, which tells the library the routers of the AS:

```C
struct scion_topology *topology;
int ret = scion_topology_from_endhost_api(&topology, "https://endhost.example.org", 0);
```

The last argument is the local AS, or 0 if the endhost API serves only one AS. Over https, the library verifies the
certificate of the endhost API with the CA certificates of the system: the PEM file of `SSL_CERT_FILE`, or else the CA
bundle of the system, such as `/etc/ssl/certs/ca-certificates.crt`, or the certificate bundle of ESP-IDF on the ESP32.
For a private CA, pass its PEM file instead:

```C
int ret = scion_topology_from_endhost_api_with_ca(&topology, "https://endhost.example.org", 0, "endhost-ca.pem");
```

The URL can also be `http://<host>[:<port>]`, which does not authenticate the endhost API and needs a trusted
network, such as the loopback interface of the host, see `examples/endhost_api.c`.

Check the return code (`ret`) to ensure the topology was created successfully. A non-zero value indicates an error —
refer to the API documentation for error code explanations.

Once the topology is initialized, create a `scion_network` from the topology:

```C
struct scion_network *network;
ret = scion_network(&network, topology);
```

This network object will be used to create new SCION sockets that are able to communicate with the SCION network.

### Creating a Socket

The csnet library currently supports UDP and SCMP (SCION’s equivalent of ICMP) sockets. Similarly to BSD sockets, a
SCION socket can be created as follows:

```C
struct scion_socket *scion_sock;
ret = scion_socket(&scion_sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, network);
```

The socket is created by providing the local address family (in this case `SCION_AF_INET`), the socket type (in this
case `SCION_SOCK_DGRAM`), the socket protocol (in this case `SCION_PROTO_UDP`) and the local network.

#### Socket Operations

Similarly to BSD sockets, SCION sockets can:

- `scion_bind()` — bind the socket to a local address
- `scion_connect()` — connect the socket to a remote address
- `scion_send()`, `scion_recv()` — send/receive data over a connected socket
- `scion_sendto()` — send data to a specific destination and path
- `scion_recvfrom()` — receive data along with additional information such as the sender address and the incoming path
- `scion_sendmsg()` — send a message to a specific destination and path
- `scion_recvmsg()` — receive a message along with the incoming path

#### Key Differences from BSD Sockets

Some of the key differences between SCION sockets and BSD sockets are:

- SCION sockets require topology information (via the `scion_network` object).
- Sending packets requires not only the destination IP address and port but also the destination IA (`scion_ia`). The IA
  is a combination of the ISD identifier and the AS number (e.g. `2-ff00:0:222`). The IA can be found in the
  `isd_as` field of the `topology.json` of an AS.
- When sending data to a destination host, the path the packet should take through the SCION network can be
  explicitly defined. Available paths to a specific destination AS can be retrieved with
  `scion_path_collection_fetch()`.

### Freeing resources

Be sure to free all dynamically allocated resources when they are no longer needed:

- use `scion_close()` to free sockets
- use the appropriate freeing functions for `scion_topology`, `scion_network`, etc.

### Linking the library

When linking your application, link against the following libraries:

- `libscion.a`
- `libnghttp2.a`
- `libz.a`
- `libprotobuf-c.a`
- `libcurl.a`

These libraries are produced during the csnet installation process.

