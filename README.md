# gemvc/mesh-docs

Technical Preview. Direct retrieval of a service-owned OpenAPI document.

This package is not a documentation generator and not a second HTTP client. It does not depend on `gemvc/library`, Registry, Sync, or Aggregator. `gemvc/documentation` is an optional suggestion for generating the JSON a service publishes.

## Installation

A normal public Composer installation is not available. `gemvc/mesh-contracts` `0.4.2` and `gemvc/mesh-http` `0.2.2` are reserved version slots and have not been published. Until those releases exist, `composer require gemvc/mesh-docs` cannot resolve this manifest from Packagist.

The committed manifest has no path repositories and no `*.999` aliases. Candidate CI installs the unpublished dependency revisions in a temporary Composer file that is not part of this package.
