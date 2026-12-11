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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Replication;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function str_repeat;

final class NodeIdTest extends TestCase
{
    #[DataProvider('usableNameProvider')]
    public function test_it_keeps_the_name_it_is_given(string $name): void
    {
        self::assertSame(
            $name,
            (new NodeId($name))->toString(),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function usableNameProvider(): iterable
    {
        yield 'letters of either case and digits' => ['DC1'];
        yield 'hyphens and underscores' => ['edge_eu-1'];
        yield 'one character' => ['a'];
        yield 'the longest allowed' => [str_repeat(
            'a',
            64,
        )];
    }

    #[DataProvider('unusableNameProvider')]
    public function test_a_name_that_is_no_plain_label_is_refused(string $name): void
    {
        $this->expectException(InvalidArgumentException::class);

        new NodeId($name);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unusableNameProvider(): iterable
    {
        yield 'empty' => [''];
        yield 'the origin of a server with no role' => ['local'];
        yield 'that origin in another case' => ['Local'];
        yield 'a space' => ['dc 1'];
        yield 'a dot' => ['dc1.example'];
        yield 'a comma, which would add an RDN' => ['dc1,cn=manager'];
        yield 'a plus, which would add an RDN value' => ['dc1+sn=x'];
        yield 'a trailing newline' => ["dc1\n"];
        yield 'a letter outside ASCII' => ['dç1'];
        yield 'one past the longest allowed' => [str_repeat(
            'a',
            65,
        )];
    }
}
