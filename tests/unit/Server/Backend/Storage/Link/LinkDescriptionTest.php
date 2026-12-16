<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Link;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDescription;
use PHPUnit\Framework\TestCase;

final class LinkDescriptionTest extends TestCase
{
    public function test_a_description_is_lowercased_with_its_options_sorted(): void
    {
        self::assertSame(
            'member;lang-de;lang-en',
            LinkDescription::of(new Attribute('Member;Lang-EN;lang-DE')),
        );
    }

    public function test_a_description_without_options_is_its_lowercased_type(): void
    {
        self::assertSame(
            'uniquemember',
            LinkDescription::normalized('uniqueMember'),
        );
    }

    public function test_two_spellings_of_one_description_normalize_alike(): void
    {
        self::assertSame(
            LinkDescription::normalized('member;lang-en;lang-de'),
            LinkDescription::normalized('MEMBER;LANG-DE;Lang-En'),
        );
    }

    public function test_the_stored_options_are_wrapped_in_separators(): void
    {
        self::assertSame(
            ['member', ';lang-de;lang-en;'],
            LinkDescription::stored('member;lang-de;lang-en'),
        );
    }

    public function test_a_description_without_options_stores_none(): void
    {
        self::assertSame(
            ['member', ''],
            LinkDescription::stored('member'),
        );
    }

    public function test_a_stored_type_and_options_give_back_the_description(): void
    {
        self::assertSame(
            ['member;lang-de;lang-en', 'member'],
            [
                LinkDescription::fromStored(
                    'member',
                    ';lang-de;lang-en;',
                ),
                LinkDescription::fromStored(
                    'member',
                    '',
                ),
            ],
        );
    }

    public function test_each_option_is_matched_alone_and_lowercased(): void
    {
        self::assertSame(
            [
                '%;x-foo;%',
                '%;lang-en;%',
            ],
            LinkDescription::optionPatterns('Member;X-Foo;Lang-EN'),
        );
    }

    public function test_a_description_without_options_matches_any_stored_options(): void
    {
        self::assertSame(
            [],
            LinkDescription::optionPatterns('member'),
        );
    }
}
