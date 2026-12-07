# Credits

This page lists only disclosed findings: a fix has shipped and the advisory or pull request is public. Reports that are still open live in a private record
until they reach that point.

## Advisories

| Project                                                                           | Advisory                                                                                                        | Severity | Fixed in                          | Credit                                  |
| --------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | -------- | --------------------------------- | --------------------------------------- |
| [walinejs/waline](https://github.com/walinejs/waline) (`@waline/admin`)           | [GHSA-5wr5-pp2m-hmvg](https://github.com/walinejs/waline/security/advisories/GHSA-5wr5-pp2m-hmvg)               | High     | 0.36.2                            | Reporter (independent duplicate report) |
| [requarks/wiki](https://github.com/requarks/wiki) (Wiki.js)                       | [GHSA-fc5w-88r3-f59w](https://github.com/requarks/wiki/security/advisories/GHSA-fc5w-88r3-f59w)                 | Medium   | 3.7.0                             | Reporter                                |
| [builderz-labs/mission-control](https://github.com/builderz-labs/mission-control) | [GHSA-6p9c-vg7g-vxgj](https://github.com/builderz-labs/mission-control/security/advisories/GHSA-6p9c-vg7g-vxgj) | Medium   | 2.4.0                             | Reporter                                |
| [lightdash/lightdash](https://github.com/lightdash/lightdash)                     | [GHSA-h3rj-mf59-gvpr](https://github.com/lightdash/lightdash/security/advisories/GHSA-h3rj-mf59-gvpr)           | Low      | 3.460.1                           | Reporter                                |
| [teableio/teable](https://github.com/teableio/teable)                             | [GHSA-2h5p-2r28-vr3g](https://github.com/teableio/teable/security/advisories/GHSA-2h5p-2r28-vr3g)               | Medium   | release.2026-12-03T16-02-08Z.4158 | Reporter                                |

## Security fixes merged upstream

| Project                                                                                   | Pull request                                                            | Fix                                           |
| ----------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- | --------------------------------------------- |
| [homebridge/homebridge-config-ui-x](https://github.com/homebridge/homebridge-config-ui-x) | [#3154](https://github.com/homebridge/homebridge-config-ui-x/pull/3154) | Pin the JWT algorithm on the websocket guards |
| [miurla/morphic](https://github.com/miurla/morphic)                                       | [#1133](https://github.com/miurla/morphic/pull/1133)                    | Linear-time regex (ReDoS)                     |
| [CapSoftware/Cap](https://github.com/CapSoftware/Cap)                                     | [#4579](https://github.com/CapSoftware/Cap/pull/4579)                   | Linear-time regex (ReDoS)                     |
| [nuxt/devtools](https://github.com/nuxt/devtools)                                         | [#1178](https://github.com/nuxt/devtools/pull/1178)                     | Linear-time regex (ReDoS)                     |
