<p align="center"><img src="docs/assets/boxe-logo.svg" alt="boxe" width="420"></p>

# boxe

Run untrusted agent workloads in microVMs on Kubernetes. The workload gets real root and can run Docker or any agent harness; everything it sends out is authenticated, policed and credentialed from outside the VM, and real credentials never enter it.

Status: design only. Nothing is built yet.

- [Architecture proposal](docs/architecture.md)
- [Glossary](GLOSSARY.md)
- [Decision records](docs/adr/)
- [Implementation plan](docs/plan/README.md)
- [Website](site/README.md): the docs as a site, built with `hack/site.sh serve`
