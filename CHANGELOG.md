# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to the following versioning pattern:

Given a version number MAJOR.MINOR.PATCH, increment:

- MAJOR version when **breaking changes** are introduced;
- MINOR version when **backwards compatible changes** are introduced;
- PATCH version when backwards compatible bug **fixes** are implemented.


## [Unreleased]
### Added
- secp384r1 (P-384) curve, signing and verifying with SHA-384 by default
### Changed
- A secp384r1 curve registered by the caller now signs and verifies with SHA-384 when no hash is given; pass SHA-256 explicitly to keep the previous default

## [1.1.0] - 2021-11-10
### Fixed
- point at infinity verification in signature and public key
- missing :crypto Erlang application reference to mix.exs
### Changed
- internal files and modules structure
- internal .Data structs to be integrated into the respective modules

## [1.0.1] - 2021-11-04
### Fixed
- signature r and s range check

## [1.0.0] - 2020-04-14
### Added
- first official version
