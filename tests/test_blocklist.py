from src.blocklist import Blocklist
from src.common_config import ConfigParseError


import dns.name

import pytest


def test_blocking():
    bl = Blocklist()
    bl.add('example.com')
    bl.add('sub.example.com')

    assert bl.is_blocked(dns.name.from_text('example.com'))

    assert bl.is_blocked(dns.name.from_text('example.com.'))
    assert bl.is_blocked(dns.name.from_text('sub.example.com.'))

    assert not bl.is_blocked(dns.name.from_text('com.'))
    assert not bl.is_blocked(dns.name.from_text('com'))
    assert not bl.is_blocked(dns.name.from_text('.'))

    assert not bl.is_blocked(dns.name.from_text('other.com.'))

    bl.add('com')

    assert bl.is_blocked(dns.name.from_text('other.com.'))
    assert bl.is_blocked(dns.name.from_text('com'))

    assert not bl.is_blocked(dns.name.from_text('.'))


def test_parsing():
    bl = Blocklist.parse(
        '''# This is a comment
        example.com # Comment
        sub.example.com bana.banana.na.
        :: a.b.c 0.1.2.3
        # Another comment''')

    assert bl.is_blocked(dns.name.from_text('example.com'))
    assert bl.is_blocked(dns.name.from_text('sub.example.com'))
    assert bl.is_blocked(dns.name.from_text('bana.banana.na'))
    assert bl.is_blocked(dns.name.from_text('a.b.c'))
    assert not bl.is_blocked(dns.name.from_text('1.2.3.4'))


def test_case_insensitivity():
    bl = Blocklist.parse(
        '''ExAmPlE.CoM
        SuB.eXaMpLe.CoM''')

    assert bl.is_blocked(dns.name.from_text('example.com'))
    assert bl.is_blocked(dns.name.from_text('sub.example.com'))
    assert bl.is_blocked(dns.name.from_text('EXAMPLE.COM'))
    assert bl.is_blocked(dns.name.from_text('SUB.EXAMPLE.COM'))


def test_ipv6_as_non_first_entry_fails():
    with pytest.raises(ConfigParseError) as ex:
        Blocklist.parse(
            '''waka.com
            example.com ::1
            hello.bye'''
        )

    assert '<string>:2' in str(ex.value)


def test_invalid_domain_fails():
    with pytest.raises(ConfigParseError) as ex:
        Blocklist.parse(
            '''waka.com
            example.com
            hello.bye.
            invalid_domain_$'''
        )

    assert '<string>:4' in str(ex.value)
