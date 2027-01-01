# Changelog

## v3.3.20 (2027-01-01)

### Bug fixes

- Support fg4278a wi-fi keys without split/guest frequency ([`a117097`](https://github.com/chemelli74/aiovodafone/commit/a1170973b2032af3dc06bfdb41b952f2daab7902))


### Documentation

- Add instructions for ai coding agents ([`5ccf313`](https://github.com/chemelli74/aiovodafone/commit/5ccf313c1a271e6484ff0b487e57b611767bf8bb))


## v3.3.19 (2026-12-31)

### Bug fixes

- Update dependency @commitlint/config-conventional to ^21.3.0 ([`f3db663`](https://github.com/chemelli74/aiovodafone/commit/f3db66312bc98290e470524ac03fb65e0547b983))


### Testing

- Replace type ignores with casts ([`ed22ed3`](https://github.com/chemelli74/aiovodafone/commit/ed22ed3e321da939b02be34b0af41436aca5b773))


### Build system

- Bump npm ranges along with the lock file ([`61d8da1`](https://github.com/chemelli74/aiovodafone/commit/61d8da1ff2bfcb9d1edd7087a3ff7b868aa17402))
- Keep devcontainer-lock.json up to date ([`2a5cddf`](https://github.com/chemelli74/aiovodafone/commit/2a5cddfad5f65dfe4d3cf9469ef04255d1816e9c))


## v3.3.18 (2026-12-31)

### Bug fixes

- Raise cannotconnect on user_lang refresh transport errors ([`c5a4c4c`](https://github.com/chemelli74/aiovodafone/commit/c5a4c4c2eeee9b085d34c2be858c6cfebb0330b9))


## v3.3.17 (2026-12-31)

### Bug fixes

- Refresh encryption key and honor back-off before login retry ([`14d74fe`](https://github.com/chemelli74/aiovodafone/commit/14d74feb139b823e2bac1a7ce243a304e81444f4))


### Build system

- Add lower bounds to all dependencies ([`b8832f3`](https://github.com/chemelli74/aiovodafone/commit/b8832f369e37b46d8aa8628bdc26f0af187a42c4))


## v3.3.16 (2026-12-21)

### Bug fixes

- Force logout of stale ultrahub session on duplicate login ([`5836586`](https://github.com/chemelli74/aiovodafone/commit/5836586660f7afe2c4ca3aa854faa41d510c9b29))


## v3.3.15 (2026-12-11)

### Bug fixes

- Replace orjson with meteorjson ([`9c3a918`](https://github.com/chemelli74/aiovodafone/commit/9c3a9186c66b4b7a6c70a4756aa2280a9542c5a0))


## v3.3.14 (2026-11-22)

### Bug fixes

- Keep probing other models after a detection read timeout ([`af46f52`](https://github.com/chemelli74/aiovodafone/commit/af46f527c6dc389c9c2d2c71520861dbe73140ec))


## v3.3.13 (2026-11-21)

### Bug fixes

- Ultrahub login timeout ([`c856fb1`](https://github.com/chemelli74/aiovodafone/commit/c856fb124baba3771ad39ff9744dae1b9037dd01))


### Build system

- Anchor the uv version lookup in pyproject.toml ([`ab69a68`](https://github.com/chemelli74/aiovodafone/commit/ab69a68b9c2547e59752a2785e01e30d71d2bfd8))
- Make cleanup scripts safer to run ([`e3fb436`](https://github.com/chemelli74/aiovodafone/commit/e3fb4366e1eb0f426748e09709316a5da83e9782))


## v3.3.12 (2026-11-06)

### Bug fixes

- Update dependency beautifulsoup4 to >=4.15.0 ([`075f12e`](https://github.com/chemelli74/aiovodafone/commit/075f12e349c4445bb1327a08164eaf12d3fdbc8a))


### Build system

- Stop grouping python dependency bumps ([`7bb3a2b`](https://github.com/chemelli74/aiovodafone/commit/7bb3a2be25c1f0608cad5143df7696ce0faf536b))
- Set minimum versions for unversioned dependencies ([`923604d`](https://github.com/chemelli74/aiovodafone/commit/923604d2a964ee12fc619039a1b6dc84f8257190))


## v3.3.11 (2026-11-02)

### Bug fixes

- Allow pycryptodome 3.x for home assistant compatibility ([`aa5f478`](https://github.com/chemelli74/aiovodafone/commit/aa5f478ce16a7224b866d90e8579e0d9f186f792))


### Refactoring

- Build probe base url with url.build ([`8b4657e`](https://github.com/chemelli74/aiovodafone/commit/8b4657efeafad4d00284d829158fe96ece030a69))


### Build system

- Target python 3.12 in pyupgrade ([`2ae1788`](https://github.com/chemelli74/aiovodafone/commit/2ae178891495f13a836c846eeae40b0af00d42ab))


## v3.3.10 (2026-10-25)

### Documentation

- Contrib-readme-action has updated readme ([`763e1ef`](https://github.com/chemelli74/aiovodafone/commit/763e1ef3e5126ae91073800cbae28164c9eee36e))


### Bug fixes

- Continue device detection after a probe timeout ([`7b1a6ea`](https://github.com/chemelli74/aiovodafone/commit/7b1a6eab46f24311c1dd51c3f2fe05987ea816a3))
- Update dependency pycryptodome to v4.2.0 ([`b0922be`](https://github.com/chemelli74/aiovodafone/commit/b0922be88c3b58066ba52103e8e3d1ba0bd1ba9a))


## v3.3.9 (2026-10-20)

### Documentation

- Contrib-readme-action has updated readme ([`a4dac9c`](https://github.com/chemelli74/aiovodafone/commit/a4dac9cdd4910d9604bea144b7231cca44d2a81a))


### Bug fixes

- Handle technicolor session check at salt request ([`9f8bd17`](https://github.com/chemelli74/aiovodafone/commit/9f8bd1770d9bdf618a46fb719c69b6d072a0ba54))


### Build system

- Stop bumping the python minor/major version ([`319d429`](https://github.com/chemelli74/aiovodafone/commit/319d4290bf3ce33a52d12b32096b0d87d0a8d95f))


## v3.3.8 (2026-10-19)

### Bug fixes

- Update dependency pycryptodome to v4.1.0 ([`85ba50e`](https://github.com/chemelli74/aiovodafone/commit/85ba50ede5ab0631fbf4cfb41455a509a83106f0))


## v3.3.7 (2026-10-18)

### Bug fixes

- Update python dependencies (major) ([`7abfea0`](https://github.com/chemelli74/aiovodafone/commit/7abfea03f15740c2386098a62248039009b2f68c))


## v3.3.6 (2026-10-18)

### Bug fixes

- Update python dependencies ([`55b0c95`](https://github.com/chemelli74/aiovodafone/commit/55b0c953e122172caefe50f7ab6368e6bc2c5fe7))


### Build system

- Update devcontainer, vscode and renovate ([`b3ea097`](https://github.com/chemelli74/aiovodafone/commit/b3ea09730af56f5cb7750bad60ea2a4d8f69eea9))
- Always use the repository .venv for uv ([`454c1c5`](https://github.com/chemelli74/aiovodafone/commit/454c1c521d2a0ae123765d5c20e66e70568d1dac))
- Bump multidict from 6.7.1 to 6.9.1 in the uv group across 1 directory ([`b9e26a9`](https://github.com/chemelli74/aiovodafone/commit/b9e26a903b944607e3096ab6244ece697222e14d))


## v3.3.5 (2026-10-04)

### Bug fixes

- Handle new firmware for ultrahub ([`96e7ab8`](https://github.com/chemelli74/aiovodafone/commit/96e7ab8323273565d96477b8d280912ec41cf1c4))


### Build system

- Move coverage config to pyproject ([`ba1e927`](https://github.com/chemelli74/aiovodafone/commit/ba1e9270aa8b84b2e564636d934cdd009fe42d29))


## v3.3.4 (2026-09-29)

### Bug fixes

- Handle voice data reply without data key ([`8eaa1e8`](https://github.com/chemelli74/aiovodafone/commit/8eaa1e825e327f9b947c708e30d7c19cafff31fc))


### Testing

- Improve tests ([`1379b1a`](https://github.com/chemelli74/aiovodafone/commit/1379b1afe5b1487d3301b4500c589888a57867bc))


### Refactoring

- Remove unreachable branches in homeware and sercomm ([`d561607`](https://github.com/chemelli74/aiovodafone/commit/d56160785a607486ff9490958dd1d54b10ac536e))


### Build system

- Pin runtime deps for mypy pre-commit hook ([`6f66c3d`](https://github.com/chemelli74/aiovodafone/commit/6f66c3da06b231f3e728c6944938d165abc27d2d))
- Align vs code terminal env and contributing guide ([`f681355`](https://github.com/chemelli74/aiovodafone/commit/f681355cd11fa0c10469c60c70985614998095ca))
- Remove unused ruff ignores ([`18d5080`](https://github.com/chemelli74/aiovodafone/commit/18d5080468584759a0d8d24c13307a148c9bf883))
- Allow orjson extension in pylint ([`21a2847`](https://github.com/chemelli74/aiovodafone/commit/21a284733eb19dc69bb0798bcf26e65b2cd927d3))
- Enable coverage collection in pytest ([`7f5d280`](https://github.com/chemelli74/aiovodafone/commit/7f5d280de1fed1db86badfbd205afdc2832a2e54))
- Replace unmaintained labels tool ([`6d918b1`](https://github.com/chemelli74/aiovodafone/commit/6d918b130fc8245e8ab4d9415eb117283295e594))
- Bump soupsieve from 2.8.4 to 2.9 in the uv group across 1 directory ([`2018c9f`](https://github.com/chemelli74/aiovodafone/commit/2018c9f915f603fc9540f607bb41ce14ff6d7052))


## v3.3.3 (2026-09-07)

### Bug fixes

- Login expired may redirect to login page ([`a5eb2df`](https://github.com/chemelli74/aiovodafone/commit/a5eb2dffaf6b88ce25f14344c2be5216e407fa10))


## v3.3.2 (2026-08-24)

### Bug fixes

- Handle timeouterror in get_device_type ([`b63f3a4`](https://github.com/chemelli74/aiovodafone/commit/b63f3a424993f5182ad375b0b7e5e25f3ebf2111))


### Build system

- Tweaks ([`cfc349b`](https://github.com/chemelli74/aiovodafone/commit/cfc349bbd1a3b1060271d2df1964003d0771b5e3))
- Fix ruff configuration ([`fa833a1`](https://github.com/chemelli74/aiovodafone/commit/fa833a168423cfab5b34664a67da72c73c70e553))


### Refactoring

- Convert all files to lf unix-style ([`22dd445`](https://github.com/chemelli74/aiovodafone/commit/22dd445fa479ac52fea41f148d25459c10b724ea))


## v3.3.1 (2026-07-24)

### Documentation

- Contrib-readme-action has updated readme ([`d3dd8c6`](https://github.com/chemelli74/aiovodafone/commit/d3dd8c6af67529018dcbb5352735b99f21420946))


### Bug fixes

- Follow redirect when logging out ([`8dcfc2c`](https://github.com/chemelli74/aiovodafone/commit/8dcfc2c3dec44aa3ccd880ae15603c1a9a584d7c))


### Build system

- Tweaks ([`a23bb23`](https://github.com/chemelli74/aiovodafone/commit/a23bb238e98936654f69b1d9c90404d9680eac78))
- Add labels to renovate prs ([`8b7778d`](https://github.com/chemelli74/aiovodafone/commit/8b7778dbdde719528025e269ad5f369da8a94e42))
- Renovate uv via regex ([`61e1ed2`](https://github.com/chemelli74/aiovodafone/commit/61e1ed2203c043ad6275676633a8747eb5b7f8ab))
- Uv version management with renovate ([`480e736`](https://github.com/chemelli74/aiovodafone/commit/480e736b5e81899d05fcac8ef72d4a9a6bd14535))
- Improve updates management ([`f0cc5a6`](https://github.com/chemelli74/aiovodafone/commit/f0cc5a6eafb9d00ab682833493badd53c10a4ead))
- Refactor uv version management ([`3ae77a7`](https://github.com/chemelli74/aiovodafone/commit/3ae77a74df367bee6547bf433dc01b702a05bb56))
- Improve update system - part 3 ([`b8eb77f`](https://github.com/chemelli74/aiovodafone/commit/b8eb77f194d31f75c09ebaee7921dc0a049cab6c))
- Improve update system - part 2 ([`edbbb42`](https://github.com/chemelli74/aiovodafone/commit/edbbb426fd9fe4a7e4a84334876ee86d34981ad6))
- Improve update system ([`523eb6c`](https://github.com/chemelli74/aiovodafone/commit/523eb6cae2b7c4522bb1107c51d42b04418010cd))
- Bump aiohttp to 3.14.0 ([`5c68a64`](https://github.com/chemelli74/aiovodafone/commit/5c68a64a8df04fe8924b3232b08b2d7cf341b806))


## v3.3.0 (2026-05-24)

### Features

- Add support for homeware routers ([`639021d`](https://github.com/chemelli74/aiovodafone/commit/639021d90e1d46e437e67c116ef5d88e22e19807))


## v3.2.1 (2026-05-24)

### Bug fixes

- Suppress sercomm known reply errors ([`440650b`](https://github.com/chemelli74/aiovodafone/commit/440650bc4c3ecba9580cd6eb32becf8ba9b974e1))


### Build system

- Modernize development environment ([`5b45b3a`](https://github.com/chemelli74/aiovodafone/commit/5b45b3a21ffbb391b9693014b6ecb7a29c7e94a7))


### Refactoring

- Pylance errors ([`adc9c82`](https://github.com/chemelli74/aiovodafone/commit/adc9c82bd9aed40502ee142bad7efb103bc3d914))
- Requests additional parameters ([`5cb72d9`](https://github.com/chemelli74/aiovodafone/commit/5cb72d986a0f23478cd83a7081ceaf0bb5c7dcec))


## v3.2.0 (2026-05-06)

### Features

- Add wi-fi management to ultrahub ([`ead0e8e`](https://github.com/chemelli74/aiovodafone/commit/ead0e8e12cdc530d36aae6cd4e8c46b457b42070))


### Testing

- Standardize the use of orjson ([`a1905b4`](https://github.com/chemelli74/aiovodafone/commit/a1905b434b335c602b2f65ad019ad22641c1d729))
- Improve sjcl tests with fixtures ([`37858f5`](https://github.com/chemelli74/aiovodafone/commit/37858f57edf8bf27b2ee9ca69c249bbe15eeec58))


### Refactoring

- Auto page result for ultrahub ([`3825ea3`](https://github.com/chemelli74/aiovodafone/commit/3825ea308eda874a2dfd6224719b0e2a4559f827))
- Avoid direct use of session requests ([`f3d8cbd`](https://github.com/chemelli74/aiovodafone/commit/f3d8cbd3e29c79f49c1852245d5fc7cd0536d559))
- Align ultrahub to use sjcl ([`24430d0`](https://github.com/chemelli74/aiovodafone/commit/24430d0e9135756b84d23ab0f53d05c34639d309))
- Optimize for testing ([`55ac007`](https://github.com/chemelli74/aiovodafone/commit/55ac0076e40401f3192c0d7ab2b3948167c4d1bd))


### Build system

- Improve environment ([`97411a7`](https://github.com/chemelli74/aiovodafone/commit/97411a75b3bbe8ce0b9874edcdc2f2b9e0edafcf))
- Bump aiohttp from 3.13.4 to 3.13.5 ([`62a6035`](https://github.com/chemelli74/aiovodafone/commit/62a6035449238401ba8f5bcfb999b9d32cdf1075))
- Bump orjson from 3.11.7 to 3.11.8 ([`c0c8de1`](https://github.com/chemelli74/aiovodafone/commit/c0c8de193dd1b82f13abf2a2a27b6c8d3144a8f9))
- Bump pygments from 2.19.2 to 2.20.0 ([`e105a62`](https://github.com/chemelli74/aiovodafone/commit/e105a621e22ed86779f5e78b1195874161ba4685))
- Bump aiohttp from 3.13.3 to 3.13.4 ([`1b8b951`](https://github.com/chemelli74/aiovodafone/commit/1b8b951dce84d4ee0e6b5f5db09fb25fef5f2f38))
- Bump codecov/codecov-action from 5 to 6 ([`071748f`](https://github.com/chemelli74/aiovodafone/commit/071748f51c6982439afd75db7b8b04f2c45ee244))
- Bump pytest-cov from 7.0.0 to 7.1.0 ([`d000ed4`](https://github.com/chemelli74/aiovodafone/commit/d000ed42a1a8d81bf9be6de9da6f10f9913ff474))
- Mypy config ([`3111126`](https://github.com/chemelli74/aiovodafone/commit/3111126e34c6d9a1da9d74b3467b86e98f168266))
- Improve and cleanup ([`b81803c`](https://github.com/chemelli74/aiovodafone/commit/b81803c7e206c247b5ee457ec2161c7e8aca35bf))


## v3.1.3 (2026-03-06)

### Bug fixes

- Guest wifi split for rhg3006 v2 model ([`2ae0119`](https://github.com/chemelli74/aiovodafone/commit/2ae0119968a56b7ee1507c2f76b6488b32bbd4eb))


### Testing

- 100% coverage ([`1e5a9cd`](https://github.com/chemelli74/aiovodafone/commit/1e5a9cdd041f8cf4fa08c2c73655d3828af8f7e5))


## v3.1.2 (2026-02-22)

### Bug fixes

- Use salt key for sjcl derived key calculation ([`02267e8`](https://github.com/chemelli74/aiovodafone/commit/02267e83c87f032b4421821a327846c9970981d3))


### Build system

- Bump cryptography from 46.0.4 to 46.0.5 ([`6c5a4b2`](https://github.com/chemelli74/aiovodafone/commit/6c5a4b2efa58892cb5d1705abca2d81918f187f6))
- Bump cryptography from 46.0.3 to 46.0.4 ([`35e4fba`](https://github.com/chemelli74/aiovodafone/commit/35e4fba95809c21488ca0efcc9363154e1bb2ce6))
- Bump orjson from 3.11.6 to 3.11.7 ([`d338f4f`](https://github.com/chemelli74/aiovodafone/commit/d338f4fb68b7afecc81f1850f5fac32668d3ec20))
- Bump orjson from 3.11.5 to 3.11.6 ([`45fad79`](https://github.com/chemelli74/aiovodafone/commit/45fad792bf3e0ae117b056b6f3f8426e861d76bc))


## v3.1.1 (2026-01-07)

### Bug fixes

- Improve advanced wifi settings for serecomm devices ([`be82cca`](https://github.com/chemelli74/aiovodafone/commit/be82cca5226b08cab23c68dbe92a7a16f4299f07))


## v3.1.0 (2026-01-05)

### Features

- Advanced wifi settings for serecomm devices ([`d7183c6`](https://github.com/chemelli74/aiovodafone/commit/d7183c678cc865a7b05b77eb826255575a5ab311))


### Build system

- Bump aiohttp from 3.13.2 to 3.13.3 ([`bf86a74`](https://github.com/chemelli74/aiovodafone/commit/bf86a742051983cc0a34320d83067daa7f05ab56))
- Bump python-semantic-release/python-semantic-release from 10.5.2 to 10.5.3 ([`e4cbc1e`](https://github.com/chemelli74/aiovodafone/commit/e4cbc1e5e6d3ec23dc7f86233a67830f574ac4ee))
- Bump pytest from 9.0.1 to 9.0.2 ([`899c9c2`](https://github.com/chemelli74/aiovodafone/commit/899c9c258de108ef869f7ba242eb8212f0af7606))
- Bump orjson from 3.11.4 to 3.11.5 ([`2fd1cc7`](https://github.com/chemelli74/aiovodafone/commit/2fd1cc7b19eb30aa768e2b4bd306abfe6e613580))
- Bump pytest from 9.0.0 to 9.0.1 ([`8c9038e`](https://github.com/chemelli74/aiovodafone/commit/8c9038e99ea7ecfb371b244cd13969cdbd021907))
- Bump actions/checkout from 5 to 6 ([`0d0aaaf`](https://github.com/chemelli74/aiovodafone/commit/0d0aaafd7855816bbdb03e9327a14b6d18b068d2))
- Bump python-semantic-release/python-semantic-release from 10.5.0 to 10.5.2 ([`7d63117`](https://github.com/chemelli74/aiovodafone/commit/7d6311782a9df0a8ce1c211bc357bdf79d231507))
- Bump python-semantic-release/python-semantic-release from 10.4.1 to 10.5.0 ([`8a41c31`](https://github.com/chemelli74/aiovodafone/commit/8a41c31569609464087e3dd531345455263eb025))
- Bump pytest from 8.4.2 to 9.0.0 ([`50ee6d8`](https://github.com/chemelli74/aiovodafone/commit/50ee6d898d564250b2f1123d028a481eb6f85a71))
- Bump aiohttp from 3.13.0 to 3.13.2 ([`409e171`](https://github.com/chemelli74/aiovodafone/commit/409e1710257762f11b6b76498516f881c10284c6))
- Bump orjson from 3.11.3 to 3.11.4 ([`8946705`](https://github.com/chemelli74/aiovodafone/commit/89467059f752a30fb299c87bc90fb15ece910e5e))
- Bump cryptography from 46.0.2 to 46.0.3 ([`e5c33b4`](https://github.com/chemelli74/aiovodafone/commit/e5c33b4c5697a15b8903898e0b9d4e8be91ebd21))


### Refactoring

- Fix typing ([`a045668`](https://github.com/chemelli74/aiovodafone/commit/a0456687df06e6097f0128189b646965d006b8d5))


## v3.0.0 (2025-10-23)

### Refactoring

- New library structure ([`8088bbb`](https://github.com/chemelli74/aiovodafone/commit/8088bbb2c5dc02e44121e9e9f08fc6b9fc2143df))
- Validate typed models ([`68b76c0`](https://github.com/chemelli74/aiovodafone/commit/68b76c01d6f06158c14e37edb395813d3058cd72))


### Testing

- Exception modelnotsupported ([`ac7c24d`](https://github.com/chemelli74/aiovodafone/commit/ac7c24dcac6d69a8e870a4e69d3da21502f3e0a9))


### Build system

- Bump browniebroke/hacktoberfest-labeler-action from 2.4.2 to 2.6.0 ([`959b324`](https://github.com/chemelli74/aiovodafone/commit/959b3247301309fb14959ad22ac01959fcaf33b8))


## v2.1.0 (2025-10-11)

### Build system

- Remove leftover ([`82a5ac8`](https://github.com/chemelli74/aiovodafone/commit/82a5ac858e87402ba0b25fe8a7d164dfaebff0bf))
- Fix semantic-release verbosity ([`35ecc3e`](https://github.com/chemelli74/aiovodafone/commit/35ecc3e4928e09e5a550a34d647cb0d840a762c8))
- Update syntax for semantic-release v10 ([`f468986`](https://github.com/chemelli74/aiovodafone/commit/f468986274932a3a43189a56773fca22123c6b96))
- Fix ci for forks ([`9026ced`](https://github.com/chemelli74/aiovodafone/commit/9026cedd96b290dc1bba7d012d1f2518178792a8))


### Documentation

- Contrib-readme-action has updated readme ([`11d7844`](https://github.com/chemelli74/aiovodafone/commit/11d7844f6a51a7f25fd9190d665b53f0ef95d123))


### Features

- Added check for ultra hub 7 ([`69374d7`](https://github.com/chemelli74/aiovodafone/commit/69374d7eb54b9469c03bf2962407e6b621f15833))


### Refactoring

- File format ([`c3517ac`](https://github.com/chemelli74/aiovodafone/commit/c3517ac531ca532c494860e5df8f6e114899c36d))
- Device settings ([`7223173`](https://github.com/chemelli74/aiovodafone/commit/72231734c3d4530061c23cee1199aa3cab18f251))


## v2.0.1 (2025-10-10)

### Bug fixes

- Missing method definition ([`f2244b9`](https://github.com/chemelli74/aiovodafone/commit/f2244b93ceceb3d2a8c78b6f173a7cd6731991f6))


## v2.0.0 (2025-10-10)

### Features

- Reworked to allow for easy addition of other device types ([`656bee9`](https://github.com/chemelli74/aiovodafone/commit/656bee96b6c6c16bf0d28ae911039bccf7b4815c))


### Refactoring

- Pylance warnings ([`7e4f398`](https://github.com/chemelli74/aiovodafone/commit/7e4f398ca48a87379fdc61196dfed3d94187985a))


### Build system

- Bump browniebroke/hacktoberfest-labeler-action from 2.4.0 to 2.4.2 ([`a4afdc9`](https://github.com/chemelli74/aiovodafone/commit/a4afdc9dd95d1d5ab189f23f0a8b3065b3f1c8d4))
- Bump tiangolo/issue-manager from 0.5.1 to 0.6.0 ([`4aca9dc`](https://github.com/chemelli74/aiovodafone/commit/4aca9dc6e430ffdbb6ee57f68cdf442f26985541))
- Bump browniebroke/hacktoberfest-labeler-action from 2.3.0 to 2.4.0 ([`e2f81ef`](https://github.com/chemelli74/aiovodafone/commit/e2f81ef32eda8d534611516b1c8dd13161e344e1))
- Bump python-semantic-release/python-semantic-release from 10.4.0 to 10.4.1 ([`821e485`](https://github.com/chemelli74/aiovodafone/commit/821e4858bf48e33f0856a21699fb270596350c50))
- Bump pytest-cov from 6.3.0 to 7.0.0 ([`1a92715`](https://github.com/chemelli74/aiovodafone/commit/1a92715e58e141980cd4a9b36ad3ba77a6174253))
- Bump python-semantic-release/python-semantic-release from 10.3.2 to 10.4.0 ([`93d768f`](https://github.com/chemelli74/aiovodafone/commit/93d768fdefd432b070d829ffa864e8eb5f143ef6))


## v1.2.1 (2025-09-08)

### Bug fixes

- Malformed sercomm device response ([`ca976b3`](https://github.com/chemelli74/aiovodafone/commit/ca976b34894e59d68ae3458b88a7b4d04855780d))


### Build system

- Bump pytest from 8.4.1 to 8.4.2 ([`dd6c47d`](https://github.com/chemelli74/aiovodafone/commit/dd6c47dbc43eab8715dca524565fbd84b5ef3d5c))
- Bump python-semantic-release/python-semantic-release from 10.3.1 to 10.3.2 ([`091f15c`](https://github.com/chemelli74/aiovodafone/commit/091f15cb9a6a98804162b7d1434498d54acdc29c))
- Bump pytest-cov from 6.2.1 to 6.3.0 ([`d19ff11`](https://github.com/chemelli74/aiovodafone/commit/d19ff115c297cf08bcb1f28dc6acd8f569c56f07))
- Bump actions/setup-python from 5 to 6 ([`d18290e`](https://github.com/chemelli74/aiovodafone/commit/d18290e0085581dffe0cfecc9802dc32122922f2))


## v1.2.0 (2025-08-13)

### Features

- Remove close() method ([`81279c3`](https://github.com/chemelli74/aiovodafone/commit/81279c3bf6e93146ff3e802cbe6b5e5d082c04fc))


### Testing

- Colorlog ([`0742b54`](https://github.com/chemelli74/aiovodafone/commit/0742b54df03d57cb75ba4ec8783e932719334835))
- Align code to aiohttp >= 3.12.7 ([`e44a064`](https://github.com/chemelli74/aiovodafone/commit/e44a064d4d82c88a74502d6e3a22314ba6f1bfe6))


### Build system

- Update pyproject ([`b449df1`](https://github.com/chemelli74/aiovodafone/commit/b449df129b7d0a3a1fc7cfb37f5932594d31a11d))
- Bump actions/checkout from 4 to 5 ([`76cba50`](https://github.com/chemelli74/aiovodafone/commit/76cba507e8ab82f0540ab67cb1749577bce02cc7))
- Bump python-semantic-release/python-semantic-release from 10.3.0 to 10.3.1 ([`f39363b`](https://github.com/chemelli74/aiovodafone/commit/f39363b28cfd80e5632bec202e61a008e7a89235))
- Bump python-semantic-release/python-semantic-release from 10.2.0 to 10.3.0 ([`10b83e1`](https://github.com/chemelli74/aiovodafone/commit/10b83e19e196abd7e0e65ecef047f180e111178d))
- Bump akhilmhdh/contributors-readme-action from 2.3.10 to 2.3.11 ([`6a851dd`](https://github.com/chemelli74/aiovodafone/commit/6a851dd0e93db35c45852d8016b4681f1d8de82c))
- Mypy and pyproject ([`ae2303b`](https://github.com/chemelli74/aiovodafone/commit/ae2303b782f5483d329e7b08501c79adf1734c28))
- Bump aiohttp from 3.12.13 to 3.12.14 ([`8c59d21`](https://github.com/chemelli74/aiovodafone/commit/8c59d21f293fe38be2327cea83b6a54cd08d4691))
- Bump python-semantic-release/python-semantic-release from 10.1.0 to 10.2.0 ([`c494659`](https://github.com/chemelli74/aiovodafone/commit/c494659002db491fbc3bc59680330c23856799ba))
- Bump pytest from 8.4.0 to 8.4.1 ([`13d86e9`](https://github.com/chemelli74/aiovodafone/commit/13d86e9109e10f07e491fb333a23b639365465f5))
- Bump pytest-cov from 6.1.1 to 6.2.1 ([`2eb7d68`](https://github.com/chemelli74/aiovodafone/commit/2eb7d68d98f4bb5dd6ae9768705b66ac6a0ce0b1))
- Bump aiohttp from 3.12.11 to 3.12.13 ([`2aef3b2`](https://github.com/chemelli74/aiovodafone/commit/2aef3b291ce416315fb0bde0cbb66e36aacce031))
- Bump python-semantic-release/python-semantic-release from 10.0.2 to 10.1.0 ([`85b59c2`](https://github.com/chemelli74/aiovodafone/commit/85b59c2961031e34151c3f4c1f30d09d3421c7f5))
- Bump aiohttp from 3.12.6 to 3.12.11 ([`9834eb1`](https://github.com/chemelli74/aiovodafone/commit/9834eb1b781e723db642a01fa7fa1a96737d1a0b))
- Bump pytest from 8.3.5 to 8.4.0 ([`c9a7c58`](https://github.com/chemelli74/aiovodafone/commit/c9a7c58c58d95d96043e5db67776d0ffa53ae1f3))


### Documentation

- Contrib-readme-action has updated readme ([`d50e5dd`](https://github.com/chemelli74/aiovodafone/commit/d50e5dd2a50832c585eba8a99a88c642588d1866))
- Pylance clienttimeout ([`d263242`](https://github.com/chemelli74/aiovodafone/commit/d2632420c8e97aabd283aaf48580795022d97d40))


### Refactoring

- Improve dev container settings ([`a1c016b`](https://github.com/chemelli74/aiovodafone/commit/a1c016bdeb0be0dbd953049d8bd48e99bd9e556f))
- Update pyproject.toml ([`6fb8e12`](https://github.com/chemelli74/aiovodafone/commit/6fb8e122601eb7e71e9009843ffc5eebd225f2f2))


## v1.1.0 (2025-06-06)

### Features

- Add ping, dns and traceroute for technicolor devices ([`8d2720d`](https://github.com/chemelli74/aiovodafone/commit/8d2720de7e0caad35749d9406dee6ad656b984e4))


### Refactoring

- Improve typing ([`12eb8ad`](https://github.com/chemelli74/aiovodafone/commit/12eb8ad53c755d758e4c23c824831749d39165b2))
- Unify post and get internal requests ([`b8566c0`](https://github.com/chemelli74/aiovodafone/commit/b8566c016213c3f7dc2a313d846f67c1eddf59f6))
- Fix typing ([`beca105`](https://github.com/chemelli74/aiovodafone/commit/beca1056180db2d2c4fcd7b3db249fffc016193b))
- Use clienttimeout - part 2 ([`4d3f161`](https://github.com/chemelli74/aiovodafone/commit/4d3f16118121818b1b5d744e1db8998e5ecbe144))
- Use clienttimeout ([`dd2ff01`](https://github.com/chemelli74/aiovodafone/commit/dd2ff010dce093a80eae45166323069653cefe1b))


### Build system

- Bump aiohttp from 3.11.18 to 3.12.6 ([`03c3a96`](https://github.com/chemelli74/aiovodafone/commit/03c3a96d36cb89fc4451f02aa5a366508edead3f))
- Bump python-semantic-release/python-semantic-release from 10.0.1 to 10.0.2 ([`c9d8d8f`](https://github.com/chemelli74/aiovodafone/commit/c9d8d8f71a65fe305dd2df9271e858c8d6c16b37))


## v1.0.0 (2025-05-26)

### Build system

- Bump python-semantic-release/python-semantic-release from 9.21.1 to 10.0.1 ([`0f455c7`](https://github.com/chemelli74/aiovodafone/commit/0f455c7d86c2f3c0e9de2d0ab74b9cb30e76baa3))
- Bump python-semantic-release/python-semantic-release from 9.21.0 to 9.21.1 ([`067a685`](https://github.com/chemelli74/aiovodafone/commit/067a68517fa0dfbdc9492362ba21ea354ca82bcc))
- Bump aiohttp from 3.11.17 to 3.11.18 ([`9f49549`](https://github.com/chemelli74/aiovodafone/commit/9f49549673420477b079102e78e4a281a24bcf2a))


### Unknown

## v0.11.0 (2025-04-24)

### Features

- Technicolor router restart ([`3400810`](https://github.com/chemelli74/aiovodafone/commit/3400810c253d09e231be8292354daf44dc795141))


## v0.10.0 (2025-04-24)

### Features

- Pass clientsession(aiohttp) as parameter ([`d33abb5`](https://github.com/chemelli74/aiovodafone/commit/d33abb5f263cb82f3136beb6336537277dbc314f))


### Build system

- Update ruff rules ([`53910ad`](https://github.com/chemelli74/aiovodafone/commit/53910adc84204ecbb4a35260a80e2ba22c31c2d3))
- Bump beautifulsoup4 from 4.13.3 to 4.13.4 ([`4e38a7e`](https://github.com/chemelli74/aiovodafone/commit/4e38a7ee289de38596608138518c8d349e1e2112))
- Bump aiohttp from 3.11.16 to 3.11.17 ([`f6e2451`](https://github.com/chemelli74/aiovodafone/commit/f6e24515def8bcf787f8ee1011777a57052ff66a))
- Bump aiohttp from 3.11.14 to 3.11.16 ([`7926721`](https://github.com/chemelli74/aiovodafone/commit/792672159b3ab9e2ebf4c4a4125aa28235838e13))
- Bump pytest-cov from 6.0.0 to 6.1.1 ([`b2c9a9c`](https://github.com/chemelli74/aiovodafone/commit/b2c9a9cf2d23b62599630a8db4b5fe8962933bbd))
- Bump aiohttp from 3.11.13 to 3.11.14 ([`bf307c8`](https://github.com/chemelli74/aiovodafone/commit/bf307c847361b07feac651981f50040fef4980b2))
- Bump pytest from 8.3.4 to 8.3.5 ([`af4cad1`](https://github.com/chemelli74/aiovodafone/commit/af4cad167695e9d36130a1900d1710683983cbfb))
- Bump aiohttp from 3.11.12 to 3.11.13 ([`78ead9d`](https://github.com/chemelli74/aiovodafone/commit/78ead9d48477560b2004a1ff9d7ba790089040c0))
- Bump python-semantic-release/python-semantic-release from 9.20.0 to 9.21.0 ([`4877815`](https://github.com/chemelli74/aiovodafone/commit/48778152a945a38cf9146304d4edc9a54ea88efc))
- Bump python-semantic-release/python-semantic-release from 9.19.1 to 9.20.0 ([`8d9578b`](https://github.com/chemelli74/aiovodafone/commit/8d9578b0f352d2425d9441f7d4b1e0ae104663ee))
- Bump python-semantic-release/python-semantic-release from 9.19.0 to 9.19.1 ([`2065186`](https://github.com/chemelli74/aiovodafone/commit/2065186074150fb7f6235457dd5e54a5c7ac7190))
- Bump python-semantic-release/python-semantic-release from 9.18.1 to 9.19.0 ([`5470bd1`](https://github.com/chemelli74/aiovodafone/commit/5470bd1b53b75bdde7d8bdc6485e804b8bafb575))
- Bump aiohttp from 3.11.11 to 3.11.12 ([`ae2a00f`](https://github.com/chemelli74/aiovodafone/commit/ae2a00f47ea8d7ec98c0ca08c67a6c3b0afe4dee))
- Bump beautifulsoup4 from 4.13.0 to 4.13.3 ([`29a8f83`](https://github.com/chemelli74/aiovodafone/commit/29a8f8378b44fc8642b94fbb6c5322d873e0eb6a))
- Bump python-semantic-release/python-semantic-release from 9.18.0 to 9.18.1 ([`877aa97`](https://github.com/chemelli74/aiovodafone/commit/877aa97acb86083dcc3a0f99d16cabca54ebcd3a))
- Bump python-semantic-release/python-semantic-release from 9.17.0 to 9.18.0 ([`bd09457`](https://github.com/chemelli74/aiovodafone/commit/bd0945797de9c8b4dd8c40591164b8f5553719dd))
- Bump beautifulsoup4 from 4.12.3 to 4.13.0 ([`c8c7b42`](https://github.com/chemelli74/aiovodafone/commit/c8c7b428156f9b1ae71883c5cbf1396699a3af73))


## v0.9.0 (2025-01-29)

### Features

- Add force parameter ([`5d3ab4f`](https://github.com/chemelli74/aiovodafone/commit/5d3ab4ff71de999f5fdca9c27ae9108b79a8b168))


### Build system

- Bump python-semantic-release/python-semantic-release from 9.16.1 to 9.17.0 ([`3295597`](https://github.com/chemelli74/aiovodafone/commit/3295597a97ee67449967bfea401babdfe99f34f6))
- Bump wagoid/commitlint-github-action from 6.2.0 to 6.2.1 ([`97cb66a`](https://github.com/chemelli74/aiovodafone/commit/97cb66a0d98ad594e51c5c46e1247fb85f4afb0c))
- Bump python-semantic-release/python-semantic-release from 9.15.2 to 9.16.1 ([`61c9750`](https://github.com/chemelli74/aiovodafone/commit/61c9750e3767163ddeb871cb362c9d07c683e367))


## v0.8.2 (2024-12-24)

### Bug fixes

- Fixed missing voice data for output ([`9ff4707`](https://github.com/chemelli74/aiovodafone/commit/9ff470705caa5692675ad94d76e70f8fb4c102bd))


### Code style

- Reorderd methods in api to have same listing as definition order of abstract class ([`2438038`](https://github.com/chemelli74/aiovodafone/commit/2438038b446b40fbc224bd13845a1d76a2b5b3a8))


### Build system

- Bump aiohttp from 3.11.10 to 3.11.11 ([`5a50dbc`](https://github.com/chemelli74/aiovodafone/commit/5a50dbc7cd58e61e84d74235214d24e7f0d6a4c0))


## v0.8.1 (2024-12-18)

### Bug fixes

- Optimize logging with ruff g004 ([`17cf4a2`](https://github.com/chemelli74/aiovodafone/commit/17cf4a23f9a899ec8481107737fa4b311e89f0f0))


### Build system

- Cleanup old settings ([`e4e7b8f`](https://github.com/chemelli74/aiovodafone/commit/e4e7b8f6b6079d110e4b34c7d5d926b53bb6d605))


## v0.8.0 (2024-12-17)

### Features

- Added docis and voice information for technicolor modems ([`bf769ad`](https://github.com/chemelli74/aiovodafone/commit/bf769adf1366f340d8516231ec93be3f8d0099b3))


### Build system

- Bump python-semantic-release/python-semantic-release from 9.15.1 to 9.15.2 ([`175b8fd`](https://github.com/chemelli74/aiovodafone/commit/175b8fd72738bcfad6354662d2a0e1ada2dfed23))
- Bump wagoid/commitlint-github-action from 6.1.2 to 6.2.0 ([`3be1313`](https://github.com/chemelli74/aiovodafone/commit/3be1313d722a47e6b6c2261c2409ebe372f9123a))
- Install poetry by default ([`f178a30`](https://github.com/chemelli74/aiovodafone/commit/f178a30253b654da929627dd0f4b131885240976))
- Fix checkout for remote branches ([`be89b7e`](https://github.com/chemelli74/aiovodafone/commit/be89b7e83301272007200fd5f98f56d991dc3bb5))
- Bump aiohttp from 3.11.9 to 3.11.10 ([`c4952c5`](https://github.com/chemelli74/aiovodafone/commit/c4952c5321f9fca1239a2f801f0a639887bd5a6c))
- Bump python-semantic-release/python-semantic-release from 9.15.0 to 9.15.1 ([`5d10748`](https://github.com/chemelli74/aiovodafone/commit/5d10748224b03b7cecbc088da0b71da088397e4a))
- Bump python-semantic-release/python-semantic-release ([`6d8bd78`](https://github.com/chemelli74/aiovodafone/commit/6d8bd78e6772e364a38aaf6ddc20cd86b7c66a61))
- Bump aiohttp from 3.11.7 to 3.11.9 ([`f283c37`](https://github.com/chemelli74/aiovodafone/commit/f283c37352d3cf9e77dd1b0ac52417027610e221))
- Bump pytest from 8.3.3 to 8.3.4 ([`49e9a2d`](https://github.com/chemelli74/aiovodafone/commit/49e9a2d9516ea6e79ab756029356722dbc6b7348))
- Bump aiohttp from 3.11.2 to 3.11.7 ([`ec5c0c4`](https://github.com/chemelli74/aiovodafone/commit/ec5c0c42b0b13560055b672d4500af6179be5cdc))
- Bump aiohttp from 3.10.10 to 3.11.2 ([`17f796c`](https://github.com/chemelli74/aiovodafone/commit/17f796ca51b18cf31d334f376bb2a3c11266da9d))
- Bump codecov/codecov-action from 4 to 5 ([`41c7400`](https://github.com/chemelli74/aiovodafone/commit/41c7400e971699bbc1d640e1eaea8a82ea57807d))
- Bump python-semantic-release/python-semantic-release ([`d180b2f`](https://github.com/chemelli74/aiovodafone/commit/d180b2fc83d78e6897610745203396068dbc2617))
- Bump python-semantic-release/python-semantic-release ([`dde42a7`](https://github.com/chemelli74/aiovodafone/commit/dde42a7af6a1dc3b4ae7d3b66637113effc7c456))
- Bump python-semantic-release/python-semantic-release ([`94dcfa4`](https://github.com/chemelli74/aiovodafone/commit/94dcfa45332ae1833dd3bea1eff8c016ef3842e1))
- Bump pytest-cov from 5.0.0 to 6.0.0 ([`9a62529`](https://github.com/chemelli74/aiovodafone/commit/9a62529d66f5be5c524be0265e2b4cb4dff35d08))


### Testing

- Cleanup .coveragerc ([`48d08fa`](https://github.com/chemelli74/aiovodafone/commit/48d08fa726bef4b2e8a1921f6b04383c8c9f2c12))


## v0.7.1 (2024-11-01)

### Bug fixes

- Fix license classifier ([`4e15884`](https://github.com/chemelli74/aiovodafone/commit/4e15884397fd9714c3d7599d74f289b51dfc1c2d))


## v0.7.0 (2024-11-01)

### Build system

- Revert to standard semantic release ([`a46a8aa`](https://github.com/chemelli74/aiovodafone/commit/a46a8aa4af33e20367d87c79aff66c72b0acfdf2))
- Add python 3.13 ([`059e38d`](https://github.com/chemelli74/aiovodafone/commit/059e38d16493bf62b1563d1f5d62f9b54021d5a7))
- Bump aiohttp from 3.10.9 to 3.10.10 ([`557c2d1`](https://github.com/chemelli74/aiovodafone/commit/557c2d13e511900ad9248ec48cad4f8df4096345))
- Migrate-config ([`f37b283`](https://github.com/chemelli74/aiovodafone/commit/f37b283c02db4983608ef37ca2200274edcf3d0a))
- Add commitlint to pre-commit ([`c7d770e`](https://github.com/chemelli74/aiovodafone/commit/c7d770e45535f16d9896c50c2a37addc289198ab))
- Bump aiohttp from 3.10.8 to 3.10.9 ([`a1e2e5e`](https://github.com/chemelli74/aiovodafone/commit/a1e2e5ea82ba360b8d6168d27de6d65f9ea84ce6))
- Bump aiohttp from 3.10.5 to 3.10.8 ([`c34f60b`](https://github.com/chemelli74/aiovodafone/commit/c34f60be76e0bb14a5091f9005b5ac89c1c67cb2))
- Bump pytest from 8.3.2 to 8.3.3 ([`6d29f90`](https://github.com/chemelli74/aiovodafone/commit/6d29f900e745dd74870be6e5b858629bffef4c98))
- Bump tiangolo/issue-manager from 0.5.0 to 0.5.1 ([`f08774d`](https://github.com/chemelli74/aiovodafone/commit/f08774d27f5fc02d90315bed3f673bc26ae5d329))
- Bump wagoid/commitlint-github-action from 6.1.1 to 6.1.2 ([`61d8d4b`](https://github.com/chemelli74/aiovodafone/commit/61d8d4b740579287d37c0bbf700827592d5c365e))
- Bump aiohttp from 3.10.4 to 3.10.5 ([`dacf0b3`](https://github.com/chemelli74/aiovodafone/commit/dacf0b302e4f190f114824b17bbd3bf64025596b))
- Bump wagoid/commitlint-github-action from 6.1.0 to 6.1.1 ([`6958b62`](https://github.com/chemelli74/aiovodafone/commit/6958b62bde7113e99a7a918b7609e6fb0f9b808d))
- Bump wagoid/commitlint-github-action from 6.0.2 to 6.1.0 ([`cd5cd8d`](https://github.com/chemelli74/aiovodafone/commit/cd5cd8d34ce3e9a347bb9a2b39b4aa13e18b4f27))
- Bump aiohttp from 3.10.2 to 3.10.4 ([`b806614`](https://github.com/chemelli74/aiovodafone/commit/b8066144a3be8b912dd99fbf71e56a0843d8bf2a))
- Bump aiohttp from 3.10.1 to 3.10.2 ([`e3b717f`](https://github.com/chemelli74/aiovodafone/commit/e3b717fb0c05c22eea26d0861a4c180aab70f54f))
- Bump wagoid/commitlint-github-action from 6.0.1 to 6.0.2 ([`4c25727`](https://github.com/chemelli74/aiovodafone/commit/4c25727e246789a5f53f524e393c810f9694fd74))
- Bump aiohttp from 3.9.5 to 3.10.1 ([`8cb2514`](https://github.com/chemelli74/aiovodafone/commit/8cb2514b5c36c12f26343ae8c397a80ae8187473))
- Bump snok/install-poetry from 1.4.0 to 1.4.1 ([`439108d`](https://github.com/chemelli74/aiovodafone/commit/439108d696e7ccd5fe5c535fc6a8c40e1761c6e1))
- Bump snok/install-poetry from 1.3.4 to 1.4.0 ([`ae04590`](https://github.com/chemelli74/aiovodafone/commit/ae045906c0bc6ca9339cb3ad9119536158a348e0))
- Bump pytest from 8.3.1 to 8.3.2 ([`2f8253b`](https://github.com/chemelli74/aiovodafone/commit/2f8253ba0db0743e2268f9e1cf40499a6a9164b2))
- Bump pytest from 8.2.2 to 8.3.1 ([`db98fb2`](https://github.com/chemelli74/aiovodafone/commit/db98fb28b13b5899565a21828b2ef4fee967c5aa))


### Features

- Drop python 3.11 support ([`b4b1fe7`](https://github.com/chemelli74/aiovodafone/commit/b4b1fe7207defadbf5bcf5c0753542fdd45756a2))
- Drop python 3.11 support ([`b4b1fe7`](https://github.com/chemelli74/aiovodafone/commit/b4b1fe7207defadbf5bcf5c0753542fdd45756a2))


## v0.6.1 (2024-06-24)

### Bug fixes

- Fix license classifier ([`f929cfc`](https://github.com/chemelli74/aiovodafone/commit/f929cfc8e62610953bd20780eafe9023a5e86647))


### Build system

- Bump pytest from 8.2.1 to 8.2.2 ([`849cafc`](https://github.com/chemelli74/aiovodafone/commit/849cafc9230aa38f6b67544e4db0b952b3b32302))
- Bump pytest from 8.2.0 to 8.2.1 ([`eff402e`](https://github.com/chemelli74/aiovodafone/commit/eff402ef05f0cc298a18df197f686e4b8a523917))
- Bump pytest from 8.1.1 to 8.2.0 ([`12cebbb`](https://github.com/chemelli74/aiovodafone/commit/12cebbb29730ebf6a470052fdba30c5b87ad8aa3))


## v0.6.0 (2024-04-28)

### Features

- Support for vodafone sercomm h300s ([`4608915`](https://github.com/chemelli74/aiovodafone/commit/46089158bdfb49c69770a08da2c9756b11619fb2))


### Build system

- Minor updates ([`d4c3202`](https://github.com/chemelli74/aiovodafone/commit/d4c3202b50c56cc231ef624a3289a5f8fec84f2d))
- Bump aiohttp from 3.9.4 to 3.9.5 ([`e0c159c`](https://github.com/chemelli74/aiovodafone/commit/e0c159ca9aa0f70baa25f56f549e6439d2e5ba1c))
- Update cfg for v6 (breakingchange) ([`17e8a3b`](https://github.com/chemelli74/aiovodafone/commit/17e8a3b223e95aa4792885a12a2b81212e9c0719))
- Bump wagoid/commitlint-github-action from 5.4.5 to 6.0.1 ([`315494f`](https://github.com/chemelli74/aiovodafone/commit/315494f42b8fca9535594752d03784e4be86787f))
- Bump aiohttp from 3.9.3 to 3.9.4 ([`09e1948`](https://github.com/chemelli74/aiovodafone/commit/09e1948338badc0d6e7013272ce41bf354f24ddb))
- Bump idna from 3.6 to 3.7 ([`694377d`](https://github.com/chemelli74/aiovodafone/commit/694377d7a46f69f176058f29ca243653bbc7ddb1))
- Typo ([`52ea33f`](https://github.com/chemelli74/aiovodafone/commit/52ea33f462bc4096a610d54bc44698579a59dd67))
- Cleanup ([`a46f537`](https://github.com/chemelli74/aiovodafone/commit/a46f5370bfe977165d8397b76d59a4db88f034f8))
- Use ruff instead of isort, black, flake8, bandit and some pre-commit-hooks ([`10a7e43`](https://github.com/chemelli74/aiovodafone/commit/10a7e4311e8a1413d4a849a9eb3783a2e5e90d45))
- Bump pytest-cov from 4.1.0 to 5.0.0 ([`0f9133f`](https://github.com/chemelli74/aiovodafone/commit/0f9133f8a20de7e52778f0ae9c02b06ddd64b10f))
- Bump pytest from 8.0.2 to 8.1.0 ([`a0cb189`](https://github.com/chemelli74/aiovodafone/commit/a0cb189dfd8bdd151ecf921d5e8ed4896e638f02))
- Bump pytest from 8.0.1 to 8.0.2 ([`322ac34`](https://github.com/chemelli74/aiovodafone/commit/322ac3422f9adb95020859853f5835dd6654896d))
- Format devcontainer.json ([`dfa1359`](https://github.com/chemelli74/aiovodafone/commit/dfa135918a24dd73db702c51794852154cd0d03d))
- Bump pytest from 8.0.0 to 8.0.1 ([`7f46bb6`](https://github.com/chemelli74/aiovodafone/commit/7f46bb69d4bb6432a50cdd08cdb34b107c33016a))
- Bump pre-commit/action from 3.0.0 to 3.0.1 ([`7b75833`](https://github.com/chemelli74/aiovodafone/commit/7b75833ddfb1ac659cc6b4a8fa443b56ed20b8d2))
- Bump aiohttp from 3.9.2 to 3.9.3 ([`57cac7e`](https://github.com/chemelli74/aiovodafone/commit/57cac7e5ef6b18b0ce81e6917717e49634c6145d))
- Revert config change for actions/checkout@v4 ([`dab728a`](https://github.com/chemelli74/aiovodafone/commit/dab728a7795c11eb772cb3db4c0ced18465a0337))
- Bump tiangolo/issue-manager from 0.4.1 to 0.5.0 ([`e8f3a7a`](https://github.com/chemelli74/aiovodafone/commit/e8f3a7ab4374dfa5daf97fa58bc3c3963f516c2d))
- Bump pytest from 7.4.4 to 8.0.0 ([`47d0af7`](https://github.com/chemelli74/aiovodafone/commit/47d0af7e479adf253992984f6b4bfdcd8a276d4c))
- Bump aiohttp from 3.9.1 to 3.9.2 ([`f83e584`](https://github.com/chemelli74/aiovodafone/commit/f83e5846be37fb6d85ca6f1c3bb7ce2fbb5e22a3))


### Refactoring

- Short parameter for config file -cf instead of -f ([`c354354`](https://github.com/chemelli74/aiovodafone/commit/c354354e41825ca2e66eac7accbb5bbe31fa4e2c))
- Make library_test.py accept json config file ([`79956dd`](https://github.com/chemelli74/aiovodafone/commit/79956dd93ce4d0778573abf19a280f8760e9cabb))


## v0.5.4 (2024-01-21)

### Bug fixes

- Check logged-in before resatrt connection/router ([`ea994a9`](https://github.com/chemelli74/aiovodafone/commit/ea994a9485312c3c1da13a75b2bd4023937e7629))


## v0.5.3 (2024-01-20)

### Bug fixes

- Improve logging ([`782537e`](https://github.com/chemelli74/aiovodafone/commit/782537e50d7aef9cc4e287f6e9bcc88fea2691f1))


## v0.5.2 (2024-01-20)

### Build system

- Use fork to force python 3.11 ([`33a3568`](https://github.com/chemelli74/aiovodafone/commit/33a35684b6cbd94b0a757037087b6e1f120e410d))
- Update semantic-release to 8.x ([`796b801`](https://github.com/chemelli74/aiovodafone/commit/796b80165fc72e5d800d08c36d8b939e122d8fcc))
- Switch ci to python 3.11 ([`aae08b5`](https://github.com/chemelli74/aiovodafone/commit/aae08b5ca6c91568b539a31312767b32dba78925))
- Bump wagoid/commitlint-github-action from 5.4.4 to 5.4.5 ([`29a4999`](https://github.com/chemelli74/aiovodafone/commit/29a4999b986fac9fc2125039279887e64705acb2))
- Bump tiangolo/issue-manager from 0.4.0 to 0.4.1 ([`ab21128`](https://github.com/chemelli74/aiovodafone/commit/ab211287db8780f5f2b5c6e49fb694b1d51bfee7))
- Bump pytest from 7.4.3 to 7.4.4 ([`def2731`](https://github.com/chemelli74/aiovodafone/commit/def27311670d94c860dcb127f153f01c9693c2c4))
- Bump actions/setup-python from 4 to 5 ([`daced71`](https://github.com/chemelli74/aiovodafone/commit/daced711768df207a0802ab41029b0f05d0b3c54))


### Bug fixes

- Various fixes for get_device_type ([`ec8f01f`](https://github.com/chemelli74/aiovodafone/commit/ec8f01fc4be5ea22927b985f8148002b11419e85))


## v0.5.1 (2023-12-03)

### Bug fixes

- Interpret connected state correctly ([`686e19a`](https://github.com/chemelli74/aiovodafone/commit/686e19a70ce31cbec55f809eb48f6a2bceef5ff7))


## v0.5.0 (2023-12-03)

### Documentation

- Explain why code lookup is needed for sercomm devices ([`b137975`](https://github.com/chemelli74/aiovodafone/commit/b137975610697db46094f19c465b7f8ec07aa7fd))


### Features

- Add specific check for sercom csrf token ([`a8f1780`](https://github.com/chemelli74/aiovodafone/commit/a8f178012ec5e1679cdb44ba080cee64ad27fa23))
- Device detection, consider none as result ([`bb5204a`](https://github.com/chemelli74/aiovodafone/commit/bb5204ab1808b40b268f0c75c272a96c5f31281d))
- Require aiohttp.clientsession to determine device type ([`cdb4637`](https://github.com/chemelli74/aiovodafone/commit/cdb46375d3c04b50dfb01c18ab82f1dc70607048))
- Add additional detection for sercomm devices ([`6a3f4c0`](https://github.com/chemelli74/aiovodafone/commit/6a3f4c03af738705c8181a0126bf891527bd66fa))
- Add method to determine a device type ([`eb4f9c5`](https://github.com/chemelli74/aiovodafone/commit/eb4f9c50f1bd78c8b05fbadcf7bf0cc6b5ea529b))


### Refactoring

- Remove device type argument ([`36978a1`](https://github.com/chemelli74/aiovodafone/commit/36978a14754aeae65e4f99ceb3490e5500dd1f2c))
- Add staticmethod decorator, line breaks ([`92cb428`](https://github.com/chemelli74/aiovodafone/commit/92cb4284825a1c4fb64941856bb246e9e81d6f81))


## v0.4.3 (2023-11-28)

### Bug fixes

- Recreate closed aiohttp session ([`a2ec07b`](https://github.com/chemelli74/aiovodafone/commit/a2ec07b150118a64323e82a0d17b079603b73a03))


### Build system

- Bump aiohttp from 3.8.6 to 3.9.0 ([`3155d11`](https://github.com/chemelli74/aiovodafone/commit/3155d11f9336aa4cd1fd0f67f49eccd05e8f02e7))
- Bump wagoid/commitlint-github-action from 5.4.3 to 5.4.4 ([`96c7b3b`](https://github.com/chemelli74/aiovodafone/commit/96c7b3b3985ef05df784789f515e620be7628042))
- Bump pytest from 7.4.2 to 7.4.3 ([`f02a0c9`](https://github.com/chemelli74/aiovodafone/commit/f02a0c9c850e91c9f9a6e6f4e8cb1194fe861449))


## v0.4.2 (2023-10-26)

### Bug fixes

- Improve failed login handling ([`c39ffd1`](https://github.com/chemelli74/aiovodafone/commit/c39ffd1439dd7d5008945fcb5946e96402429239))


## v0.4.1 (2023-10-17)

### Refactoring

- Update library_test ([`f2abc82`](https://github.com/chemelli74/aiovodafone/commit/f2abc82812ca007a83d1e6576f065b7733dc166e))


### Bug fixes

- Add timezone to convert_uptime functions ([`d37cdbd`](https://github.com/chemelli74/aiovodafone/commit/d37cdbdca87955d4e0872aad69dd7f98351bcf91))


## v0.4.0 (2023-10-16)

### Refactoring

- Inline page urls and extract login message ([`d53faa9`](https://github.com/chemelli74/aiovodafone/commit/d53faa94c698cb2e771044218a7dd2d318e6d9db))
- Use one set of header for all types of stations ([`18c2633`](https://github.com/chemelli74/aiovodafone/commit/18c2633f25328cfcb440125cb37479bf7a35db02))


### Bug fixes

- Add abstract method for convert_uptime ([`9a2bc9d`](https://github.com/chemelli74/aiovodafone/commit/9a2bc9d2105e39bf390f2101bafdb7a758e4498e))


### Features

- Add device type for technicolor devices ([`2133eb4`](https://github.com/chemelli74/aiovodafone/commit/2133eb45639f426e12ba61b8f80f9ba0b6424c74))
- Use generic post and get methods for technicolor ([`170043f`](https://github.com/chemelli74/aiovodafone/commit/170043f38fffacacfccb2001efa04bfdb53e4752))


## v0.3.2 (2023-10-12)

### Bug fixes

- Timestamp formatting works on windows ([`e614eac`](https://github.com/chemelli74/aiovodafone/commit/e614eacc0f93c638cea64ed0a685d610bd34f14f))


### Refactoring

- Make get and post more generic ([`f91daf0`](https://github.com/chemelli74/aiovodafone/commit/f91daf0a56beae2a15fcb336e4a656ca56e75604))
- Move close to common api ([`a779243`](https://github.com/chemelli74/aiovodafone/commit/a779243cacf00eb362ce30cc0552cedf213f9641))
- Add technicolor firmware api structure ([`7c52386`](https://github.com/chemelli74/aiovodafone/commit/7c52386e8e15acc1b85ad66d5251fecb64cbfe68))


### Features

- Support technicolor vodafone stations from germany ([`09989a6`](https://github.com/chemelli74/aiovodafone/commit/09989a6b83c12347fc1826a5d59da68f2a9f77b7))


### Build system

- Bump aiohttp from 3.8.5 to 3.8.6 ([`d312246`](https://github.com/chemelli74/aiovodafone/commit/d312246728d715faec30e473306ebaaf07c920a8))
- Simplify vscode and docker environments ([`0080be7`](https://github.com/chemelli74/aiovodafone/commit/0080be757f398ce37c0ca10050e9043a8e57b81d))


## v0.3.1 (2023-09-26)

### Bug fixes

- Make beautifulsoup parsing more robust ([`dc2d47b`](https://github.com/chemelli74/aiovodafone/commit/dc2d47b9aafcb8ada255b05640ae59f1b5cbc98b))


## v0.3.0 (2023-09-20)

### Features

- Connection_type() ([`f0d82a3`](https://github.com/chemelli74/aiovodafone/commit/f0d82a33ca8824bcbb0deb02a1f2c0f13d7f13a3))


### Build system

- Remove bs4 dependency ([`9657b82`](https://github.com/chemelli74/aiovodafone/commit/9657b8258cb53b67cc83652fcb5ba37d41e99134))


## v0.2.1 (2023-09-19)

### Build system

- Fix commitlint ([`54becb6`](https://github.com/chemelli74/aiovodafone/commit/54becb6d9e9deb41eab1aa76caa79681eb8c3686))
- Pre-commit manual autoupdate ([`c88d9e4`](https://github.com/chemelli74/aiovodafone/commit/c88d9e493e010baba827a8861ece5dfc24cdbb13))
- Update poetry ([`ec46100`](https://github.com/chemelli74/aiovodafone/commit/ec461002d2c5d644957e3435e97c54727dcc4dbf))
- Fix poetry lock hook ([`51fb510`](https://github.com/chemelli74/aiovodafone/commit/51fb51049029da10bd968b8dade8c0c47e1cd4df))


### Bug fixes

- Mypy new version's complains ([`b8a552d`](https://github.com/chemelli74/aiovodafone/commit/b8a552d4015995135f1c80faa21fee388985b82e))


## v0.2.0 (2023-09-10)

### Bug fixes

- Missing wifi band info on some models ([`304c254`](https://github.com/chemelli74/aiovodafone/commit/304c254e7c3895bbc7b636c0a56523fbef4cc3ea))


### Features

- Basic checks to verify if model is supported ([`c3c34ff`](https://github.com/chemelli74/aiovodafone/commit/c3c34ff442008ec009299b882906041c51b3ef14))


### Build system

- Fix labels permission ([`7e43c06`](https://github.com/chemelli74/aiovodafone/commit/7e43c06cedc8e4edfa22b0dcaad3a3f799f585af))
- Bump actions/checkout from 3 to 4 ([`b1bc21b`](https://github.com/chemelli74/aiovodafone/commit/b1bc21bbb7c36845680a38446d0137e03f6bc454))
- Bump pytest from 7.4.1 to 7.4.2 ([`de654a3`](https://github.com/chemelli74/aiovodafone/commit/de654a3539c956e331bde8c44eafac6bd2cf6ab5))
- Bump pytest-cov from 3.0.0 to 4.1.0 ([`9d155fa`](https://github.com/chemelli74/aiovodafone/commit/9d155faec0593af82c49b120e582cf874408bcbb))
- Bump wagoid/commitlint-github-action from 5.4.1 to 5.4.3 ([`dd0c473`](https://github.com/chemelli74/aiovodafone/commit/dd0c473f625dc87a7881c41103114a63c75fffc9))
- Bump snok/install-poetry from 1.3.3 to 1.3.4 ([`9c11fdc`](https://github.com/chemelli74/aiovodafone/commit/9c11fdc3d322af1e517a75baa23b9bea27809913))


## v0.1.0 (2023-09-07)

### Bug fixes

- Handle credentials with special characters ([`1b4a6cd`](https://github.com/chemelli74/aiovodafone/commit/1b4a6cd5af2c6c644b2077515ad3164faab30c64))


### Features

- Full sensor data, restart connection/router ([`3f40512`](https://github.com/chemelli74/aiovodafone/commit/3f40512e5170bb3e1173ceafa6d7d44ee02a45eb))


## v0.0.8 (2023-09-05)

### Bug fixes

- Labels ([`2e24074`](https://github.com/chemelli74/aiovodafone/commit/2e240749b1c41b7c3a025947191b68d92b7438a4))


## v0.0.7 (2023-09-05)

### Bug fixes

- Legacy device login ([`8b10e98`](https://github.com/chemelli74/aiovodafone/commit/8b10e98170d6c99929a25fed1ca43b504a51dc81))


## v0.0.6 (2023-08-22)

### Bug fixes

- Poetry lock ([`b489804`](https://github.com/chemelli74/aiovodafone/commit/b4898044c77a6172cc28796f57832951cf2281f2))


## v0.0.5 (2023-07-28)

### Bug fixes

- Stop script if login fails ([`3a31c02`](https://github.com/chemelli74/aiovodafone/commit/3a31c025660443c3455f5d3e2acab4721c34a0be))
- Drop python 3.9 ([`dd2ecb6`](https://github.com/chemelli74/aiovodafone/commit/dd2ecb66a9d5be687c4c576ae3e806f24791d6a5))


## v0.0.4 (2023-07-01)

### Bug fixes

- Adjust permissions to allow release ([`c8667b4`](https://github.com/chemelli74/aiovodafone/commit/c8667b463f339b7001ee4e6314610065ac9b9c6d))
- Remove legacy python versions that do not support old typing ([`c6d6a87`](https://github.com/chemelli74/aiovodafone/commit/c6d6a8789a723487c65c4bc84ed71d250a987821))
- Add some basic sanity tests ([`1d813d3`](https://github.com/chemelli74/aiovodafone/commit/1d813d3aa798221ceb982ae6b32bb3b5c942422a))
- Dependencies fix ([`118e1b3`](https://github.com/chemelli74/aiovodafone/commit/118e1b335b2cb9132295ba8e59cc84d77caef4ee))


### Unknown

### Build system

- 0.0.2 ([`213850d`](https://github.com/chemelli74/aiovodafone/commit/213850dd9e547838a77b1aab06d15eb532292871))
- First code version ([`0ff2c8e`](https://github.com/chemelli74/aiovodafone/commit/0ff2c8ec116f7d1882e70938d118557e0ecaa1f6))


### Refactoring

- Logout/close ([`8d053c3`](https://github.com/chemelli74/aiovodafone/commit/8d053c329dbb349728bcd642803d3bd446551b16))
