/**
 * index-identity.h - Built-in signaling index identity.
 * Summary: Self-signed certificate and key used by local indexes.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_INDEX_IDENTITY_H
#define KC_REDP2P_INDEX_IDENTITY_H

static const char kc_redp2p_index_certificate[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDJTCCAg2gAwIBAgIUeQVvyBJhEu3045yr3nSEfa9RP6owDQYJKoZIhvcNAQEL\n"
    "BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTEyOTEzMTI1MloXDTM2MTEy\n"
    "NjEzMTI1MlowFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF\n"
    "AAOCAQ8AMIIBCgKCAQEAw66R27OaX0aOH7Hh0Wp7bl/DBmMTElrX0+bwXELWE1Bb\n"
    "ItlYfTAPu/5WKTo4nxUrzshKsMw12sbZ4uMw2CbZvwEwoTxfIA4IJcvdQ19i7EmC\n"
    "K0zysZyJmREL7ZcncXrkIVchxs7VS35jdPL5e5aZ40170SDImzb0wCzZIX5I+NhM\n"
    "JAAnhoi4oAqB0/Kf1UUtZby7ekNoGwkXBe1siE7YZNjE5tfzLFgSF1YcMTE85GMJ\n"
    "aZa2nj6SoPO7cR5sFEyZqy5QUgmyfyAp3dxyr4LvQ3WefUVCt/Z+Q5y7o/RjleQr\n"
    "ictO0TEwtN8IKRTN9sOjn1FX3ExrS+OUbrlV2JDIaQIDAQABo28wbTAdBgNVHQ4E\n"
    "FgQU/7jTVKWkZ2WEk9mZBQTLMOzPc5swHwYDVR0jBBgwFoAU/7jTVKWkZ2WEk9mZ\n"
    "BQTLMOzPc5swDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARhwR/AAABgglsb2Nh\n"
    "bGhvc3QwDQYJKoZIhvcNAQELBQADggEBAIkZUCBvWf4UtJudCPAYdptapsm9a81B\n"
    "MCID/h1AKpGSqxOaI2LWrdbn2omWT1rWsE2QZCJG4ojVHJNu4apYMp6tS1kCyTiK\n"
    "I2TCPyIbk7Ou/YI3z/OwQPXOSgvwsLHqHKe/LULVMtVUZxd6AiKxqWvWfaqHhJ0q\n"
    "X7LPK/fpgiB4WRvTEf2R7nE17tsfA5LVEcPncEBRMESW2g3j19s15EQ+aCiMuSce\n"
    "aiY/RfxNBy4YFfkGsH9XD0wrqcYEmKcKUK6hwhbjjDDQHvEemGaCGw1aCzuCd9ZW\n"
    "5XaTIL+somhUE9CyExW+YhEEZnphhZo9XMOtdyddFjDhnIPBMj7sEz4=\n"
    "-----END CERTIFICATE-----\n"
    ;

static const char kc_redp2p_index_private_key[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDDrpHbs5pfRo4f\n"
    "seHRantuX8MGYxMSWtfT5vBcQtYTUFsi2Vh9MA+7/lYpOjifFSvOyEqwzDXaxtni\n"
    "4zDYJtm/ATChPF8gDggly91DX2LsSYIrTPKxnImZEQvtlydxeuQhVyHGztVLfmN0\n"
    "8vl7lpnjTXvRIMibNvTALNkhfkj42EwkACeGiLigCoHT8p/VRS1lvLt6Q2gbCRcF\n"
    "7WyITthk2MTm1/MsWBIXVhwxMTzkYwlplraePpKg87txHmwUTJmrLlBSCbJ/ICnd\n"
    "3HKvgu9DdZ59RUK39n5DnLuj9GOV5CuJy07RMTC03wgpFM32w6OfUVfcTGtL45Ru\n"
    "uVXYkMhpAgMBAAECggEAAp68QjpR51OtBHyfvuuTkoNCu7uo3jaMLECr2Dhm4GRT\n"
    "jBBn8Gkr1MMPiUbHyk2AxCiHY32gfPjrou+S0FoY0UdlTMtfpLC7aDImGMhWrT5A\n"
    "uW6y0zD64KtLQxeihhD0rAOcJqrPTU74avDz6TU3g0Ue0sqDFRzzwvz2vU2REY/h\n"
    "2qBZ1u7Bb21miLQOW2usOaZQD+PaHF+os/zJjcCJoAn1Lg6JpC+5WBIRNwoBQiPy\n"
    "/syQQWnl47sLBV61A2iYCfB9P8xUgQY0uRiJsdCy9s6J76c2KtoRGJnomowMsOAk\n"
    "08weIywna4z2EBL7IkDFpqYfMq40RZanpJUvB7pSdwKBgQDibJr8G3GSxWuHmR55\n"
    "9wh4DJYD7wsgHemH0Y0tcv8RCq9NozTOU/82/+Bt11xl1UG94wzgN6PyTscVCu+P\n"
    "/879EnY6D95wXZ2oIWqOEhHcUbpgKqjopA5crXaCmTsw5wod14vHEMLOUSBYvJ+h\n"
    "FSdzYKpzVT3Ea5LwT/x6lNYZqwKBgQDdPfjx3Px+DSO6vxsFyKPLknd3cr0q5R8+\n"
    "yb+h+Ix++pf4f/arRVm431N248JfsianDw36lTy+enQywB4eaqr+BvzhzsN1FOdg\n"
    "PnvfjW1YhaRFag1z4MjI2WS9plIlI5hacMTfoEFIqDEoxrzh1h0qJCuIQAwvnayd\n"
    "7JwAx1iaOwKBgQDRK6GVqsil3Sk0MDjeVV8GgCIJ6kft2JRHe0efp++IT8WYxF/h\n"
    "B+nqZkFvV5etH3BHOjxH2j7jdvElOGANODWAxxBfHQ/R4Dnn+07Thk/np7y0YFR/\n"
    "7iayaTDk/yeWSqmm3dvr/0jnjjyCnWYeSkuSo8dzGlkgXnx08n98wohzVwKBgB2d\n"
    "vyZ5Y59oGOFV1cM3cZ29tJpb1LDaTQ11ql5/TCdvWkqcrqOMvA8AbkbbBFkVGxF/\n"
    "9WoW8jO5Zraoex+tPciVnOKJcCbLLpH2q1RotTuFYFEeekCJ1bb1SwQMMLDiC/IH\n"
    "aINbC4IzaalAuWYt6GeMwfsSP89b9xCI7PU5ukWjAoGAVG7akaaZ3WBcmdbABJdk\n"
    "eYnk1CDDrk+gKKWIe+EnA0JFrKjNhHpFMhEFW0W/lBPEYowIe59HrJf3s0T6HwUL\n"
    "p10mKaB3BMz5ZLV28TCaahy9SDm3Rdi9T1HfbRpJz+fQMue9oxlLp835shX++FO8\n"
    "F3MTZqROawvKWP6/vIrQ6MA=\n"
    "-----END PRIVATE KEY-----\n"
    ;

#endif
