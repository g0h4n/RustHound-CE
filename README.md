<p align="center">
    <picture>
        <source media="(prefers-color-scheme: dark)" srcset="https://github.com/g0h4n/RustHound-CE/raw/main/img/rusthoundce-transparent-dark-theme.png">
        <source media="(prefers-color-scheme: light)" srcset="https://github.com/g0h4n/RustHound-CE/raw/main/img/rusthoundce-transparent-light-theme.png">
        <img src="https://github.com/g0h4n/RustHound-CE/raw/main/img/rusthoundce-transparent-dark-theme.png" alt="rusthound-ce logo" width='250' />
    </picture>
</p>

<hr />

RustHound-CE is a cross-platform and cross-compiled BloodHound collector tool written in Rust, making it compatible with Linux, Windows, and macOS. It collects over either LDAP(S) or ADWS (Active Directory Web Services), and generates all the JSON files that can be analyzed by BloodHound Community Edition. This version is only compatible with [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound). The version compatible with [BloodHound Legacy](https://github.com/BloodHoundAD/BloodHound) can be found on [NeverHack's github](https://github.com/NH-RED-TEAM/RustHound).

RustHound was created during my years as a pentester at Armature Technologies, renamed later Opencyber then NeverHack. I would like to thanks NeverHack for giving me time to research and develop the original RustHound project, which is still available on their github. We've decided to continue working together to contribute to both versions. This one will remain compatible with the community edition, and the NeverHack version with the Legacy version of BloodHound.

- [HELP.md](HELP.md) - How to compile it? How to install it? How to use it?
- [CHANGELOG.md](CHANGELOG.md) - A record of all significant version changes
- [ROADMAP.md](ROADMAP.md) - List of planned evolutions
- [CONTRIBUTING.md](CONTRIBUTING.md) - How to contribute to the project
- [INTEGRATION.md](INTEGRATION.md) - How to use RustHound-CE as a library in your Rust project?
- [LINKS.md](LINKS.md) - Useful resources

# Quick usage

## Compilation

This project can be compiled directly from `make` command like:

```bash
# Compile it for your current system
make release
# Compile it for Windows
make windows
```

Or using `docker` like below:

```bash
docker build --rm -t rusthound-ce .

# Then
docker run --rm -v $PWD:/usr/src/rusthound-ce rusthound-ce help
docker run --rm -v $PWD:/usr/src/rusthound-ce rusthound-ce release
docker run --rm -v $PWD:/usr/src/rusthound-ce rusthound-ce windows
docker run --rm -v $PWD:/usr/src/rusthound-ce rusthound-ce linux
```

## Installation

<a href="https://crates.io/crates/rusthound-ce"><img alt="Crates.io Version" src="https://img.shields.io/crates/v/rusthound-ce"> <img alt="Crates.io Total Downloads" src="https://img.shields.io/crates/d/rusthound-ce?color=f74c00"></a>

Make sure the [required dependencies](https://github.com/g0h4n/RustHound-CE/blob/main/HELP.md#required-dependencies) are installed.

```bash
# Install and/or update RustHound-CE from cargo command
cargo install rusthound-ce
```

## Usage

Here's an example of a command to collect domain objects and obtain the zip archive containing the json files to be imported into BloodHound CE:

```bash
rusthound-ce -d DOMAIN.LOCAL -u USERNAME@DOMAIN.LOCAL -z
```

More information and examples with how to compile RustHound-CE or how to use RustHound-CE can be found directly on the [help page](HELP.md).

# Special thanks to 

[![](https://github.com/NH-RED-TEAM.png?size=50)](https://github.com/NH-RED-TEAM)
[![](https://github.com/f3rn0s.png?size=50)](https://github.com/f3rn0s)
[![](https://github.com/barney0.png?size=50)](https://github.com/barney0)
[![](https://github.com/Mayfly277.png?size=50)](https://github.com/Mayfly277)
[![](https://github.com/spyr0-sec.png?size=50)](https://github.com/spyr0-sec)
[![](https://github.com/z-jxy.png?size=50)](https://github.com/z-jxy)
[![](https://github.com/0xdf223.png?size=50)](https://github.com/0xdf223)
[<img src="https://pbs.twimg.com/profile_images/859140652617142272/z79HkNvx_400x400.jpg" alt="IppSec" width="50"/>](https://github.com/IppSec)
[![](https://github.com/aancw.png?size=50)](https://github.com/aancw)
[![](https://github.com/karanabe.png?size=50)](https://github.com/karanabe)
[![](https://github.com/AlexLinov.png?size=50)](https://github.com/AlexLinov)
[![](https://github.com/devdudumuniz.png?size=50)](https://github.com/devdudumuniz)
[![](https://github.com/luckystars0612.png?size=50)](https://github.com/luckystars0612)
[![](https://github.com/dmarsoev.png?size=50)](https://github.com/dmarsoev)
[![](https://github.com/rtpt-romankarwacik.png?size=50)](https://github.com/rtpt-romankarwacik)
[![](https://github.com/marbas207.png?size=50)](https://github.com/marbas207)
[![](https://github.com/n3oari.png?size=50)](https://github.com/n3oari)
[![](https://github.com/thankgod4rob.png?size=50)](https://github.com/thankgod4rob)
[![](https://github.com/bandrel.png?size=50)](https://github.com/bandrel)
[![](https://github.com/ABiswasDev.png?size=50)](https://github.com/ABiswasDev)
