from src.zone import parse_zone

import dns.name

import pytest


def test_valid():
    parse_zone(
        '''$ORIGIN example.com.'''
    )

    parse_zone(
        '''$ORIGIN example.com.
@ 6 SOA ns1.example.com. hostmaster.example.com. 5 4 3 2 1'''
    )


def test_domain_case_insensitive():
    zone = parse_zone(
        '''$ORIGIN examPLE.cOm.
EXAMple.coM. 6 SOA ns1.example.com. hostmaster.example.com. 5 4 3 2 1'''
    )

    assert zone.origin == dns.name.from_text('example.com.')


def test_no_origin_invalid():
    with pytest.raises(Exception):
        parse_zone(
            '''@ 6 SOA ns1.example.com. hostmaster.example.com. 5 4 3 2 1'''
        )


def test_relative_origin_invalid():
    with pytest.raises(Exception):
        parse_zone(
            '''$ORIGIN example.com'''
        )


def test_cname_with_other_records_invalid():
    with pytest.raises(Exception):
        parse_zone(
            '''$ORIGIN example.com.
$TTL 6
@ SOA ns.example.com. hostmaster.example.com. 5 4 3 2 1
my.example.com CNAME example.com
my.example.com A 1.2.3.4'''
        )
