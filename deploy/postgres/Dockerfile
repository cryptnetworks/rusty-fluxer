# SPDX-License-Identifier: AGPL-3.0-or-later
FROM docker.io/library/postgres:17.12-alpine3.25@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67

# Keep official startup and initdb behavior. Replace only the root-to-postgres
# exec in the two scripts from docker-library/postgres d01214e73b32f5c9795c54fc70ee169fbb9ea03d.
RUN set -eux; \
    printf '%s  %s\n' \
      '48647812e68165e2943abe82a1a7cb8364d6e9f8b6b6aefc179868b66a327c46' /usr/local/bin/docker-entrypoint.sh \
      '922ade6b23a312e65023349b36e873752b15ff38ae4c0ae461d74451e104f312' /usr/local/bin/docker-ensure-initdb.sh \
      | sha256sum -c -; \
    apk add --no-cache 'su-exec=0.3-r0'; \
    for startup in /usr/local/bin/docker-entrypoint.sh /usr/local/bin/docker-ensure-initdb.sh; do \
      sed -i 's|exec gosu postgres |exec /sbin/su-exec postgres |' "$startup"; \
      grep -Fq 'exec /sbin/su-exec postgres ' "$startup"; \
      test -x "$startup"; \
      bash -n "$startup"; \
    done; \
    rm /usr/local/bin/gosu; \
    test ! -e /usr/local/bin/gosu; \
    test ! -u /sbin/su-exec; \
    test "$(/sbin/su-exec postgres sh -ec 'printf "%s:%s:%s:%s" "$(id -u)" "$(id -g)" "$(id -G)" "$HOME"')" = '70:70:70:/var/lib/postgresql'
