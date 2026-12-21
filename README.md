# keycloak-authz-resource-users

Adds new endpoint that allows querying users allowed to access to given authz resource

## Compatibility

This version targets Keycloak 26.8.4. Rebuild and replace the provider JAR when
upgrading Keycloak; a JAR built for Keycloak 25 uses authorization classes that
have since moved.

Build with Maven and JDK 21 or later using `mvn package`. The integration tests
require Docker and run against Keycloak 26.8.4.