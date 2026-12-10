FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && (id ubuntu >/dev/null 2>&1 || useradd --create-home --shell /bin/sh ubuntu) \
    && usermod --password '-' ubuntu
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /usr/local/bin/start-ssh-fixture
EXPOSE 2222
ENTRYPOINT ["/bin/sh", "/usr/local/bin/start-ssh-fixture"]
