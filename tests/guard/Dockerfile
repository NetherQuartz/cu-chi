FROM ubuntu:24.04
RUN apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=15 update && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=15 install -y --no-install-recommends \
    iproute2 nftables openssh-server sudo util-linux \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
