# goodapp

A small fixture service used to prove the production gate can pass.
Run it with `node src/index.js`, test it with `npm test`, and deploy it
through the CI pipeline in `.github/workflows/ci.yml`. Configuration
comes from the environment; see `.env.example` for the variable names.
Production runs the same lockfile-pinned dependencies that CI tested.
