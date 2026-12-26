import ssl


async def connect(password="hardcoded", version=ssl.PROTOCOL_SSLv3):
    return version


class Client:
    async def connect(
        self,
        password="hardcoded",
        version=ssl.PROTOCOL_SSLv3,
    ):
        return version


async def clean(password=None, version=ssl.PROTOCOL_TLSv1_2):
    return version
