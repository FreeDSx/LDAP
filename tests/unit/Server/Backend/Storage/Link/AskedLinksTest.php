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

use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkTarget;
use PHPUnit\Framework\TestCase;

use function iterator_to_array;

final class AskedLinksTest extends TestCase
{
    private AskedLinks $subject;

    protected function setUp(): void
    {
        $this->subject = AskedLinks::of([
            [
                LinkTarget::of(
                    'CN=A,DC=X',
                    true,
                ),
                'CN=A,DC=X',
            ],
            [
                LinkTarget::of(
                    "cn=a,dc=x#'01'B",
                    true,
                ),
                "cn=a,dc=x#'01'B",
            ],
            [
                LinkTarget::of(
                    'cn=b,dc=x',
                    true,
                ),
                'cn=b,dc=x',
            ],
        ]);
    }

    public function test_a_value_naming_no_uid_and_one_naming_a_uid_on_the_same_entry_are_looked_up_apart(): void
    {
        self::assertSame(
            ['CN=A,DC=X', "cn=a,dc=x#'01'B", null, null],
            [
                $this->subject->valueOf(
                    'cn=a,dc=x',
                    '',
                ),
                $this->subject->valueOf(
                    'cn=a,dc=x',
                    '#01',
                ),
                $this->subject->valueOf(
                    'cn=b,dc=x',
                    '#01',
                ),
                $this->subject->valueOf(
                    'cn=c,dc=x',
                    '',
                ),
            ],
        );
    }

    public function test_it_names_each_entry_once_and_gives_each_link_with_its_value(): void
    {
        self::assertSame(
            [
                ['cn=a,dc=x', 'cn=b,dc=x'],
                [
                    ['cn=a,dc=x', '', 'CN=A,DC=X'],
                    ['cn=b,dc=x', '', 'cn=b,dc=x'],
                    ['cn=a,dc=x', '#01', "cn=a,dc=x#'01'B"],
                ],
            ],
            [
                $this->subject->names(),
                iterator_to_array(
                    $this->subject->links(),
                    false,
                ),
            ],
        );
    }

    public function test_it_is_empty_only_when_no_value_was_asked(): void
    {
        self::assertSame(
            [true, false],
            [
                AskedLinks::of([])->isEmpty(),
                $this->subject->isEmpty(),
            ],
        );
    }

    public function test_a_dn_that_reads_as_a_number_is_named_and_given_back_as_a_string(): void
    {
        $subject = AskedLinks::of([
            [
                LinkTarget::of(
                    '123',
                    true,
                ),
                '123',
            ],
            [
                LinkTarget::of(
                    "123#'01'B",
                    true,
                ),
                "123#'01'B",
            ],
        ]);

        self::assertSame(
            [
                ['123'],
                [
                    ['123', '', '123'],
                    ['123', '#01', "123#'01'B"],
                ],
            ],
            [
                $subject->names(),
                iterator_to_array(
                    $subject->links(),
                    false,
                ),
            ],
        );
    }
}
