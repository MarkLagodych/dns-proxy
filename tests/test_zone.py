from src.zone import parse_zone

import pytest


def test_valid():
    parse_zone(
        '''$ORIGIN example.com.'''
    )

    parse_zone(
        '''$ORIGIN example.com.
@ 6 SOA ns1.example.com. hostmaster.example.com. 5 4 3 2 1'''
    )


def test_no_origin():
    with pytest.raises(Exception):
        parse_zone(
            '''@ 6 SOA ns1.example.com. hostmaster.example.com. 5 4 3 2 1'''
        )
