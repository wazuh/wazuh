# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2


import asyncio
import time
import pytest
from uvloop import EventLoopPolicy, Loop

@pytest.fixture(scope="session")
def event_loop() -> Loop:
    asyncio.set_event_loop_policy(EventLoopPolicy())
    policy = asyncio.get_event_loop_policy()
    loop = policy.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def non_utc_timezone():
    """Set the local time zone of the process to CET/CEST (UTC+1/UTC+2) and restore it afterwards."""
    with pytest.MonkeyPatch.context() as mp:
        # POSIX rule, so it does not depend on tzdata being installed.
        mp.setenv('TZ', 'CET-1CEST,M3.5.0,M10.5.0/3')
        time.tzset()
        yield
    time.tzset()
