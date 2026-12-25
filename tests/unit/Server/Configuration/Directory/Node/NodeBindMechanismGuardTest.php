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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismGuard;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class NodeBindMechanismGuardTest extends TestCase
{
    private NodeBindMechanismGuard $subject;

    protected function setUp(): void
    {
        $this->subject = new NodeBindMechanismGuard(EntryFixture::inMemoryStorage(
            NodeFixture::entry('simple'),
            NodeFixture::entry(
                'scram',
                uuid: '0e7f0c3a-5b1d-4f6e-9a52-3c1d2e4f5a6b',
            )->set(
                'freeDSxNodeBindMechanism',
                'SCRAM-SHA-256',
            ),
        ));
    }

    public function test_settings_without_a_mechanism_a_node_binds_with_are_refused_naming_where_to_look(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        $this->expectExceptionMessage('Change how the nodes whose freeDSxNodeBindMechanism names it bind first.');

        $this->subject->assertKeepsUsed(
            self::settings('PLAIN'),
            $this->subject->allowedBy(self::settings(
                'PLAIN',
                'SCRAM-SHA-256',
            )),
        );
    }

    #[DataProvider('acceptedChangeProvider')]
    public function test_a_change_that_takes_no_used_mechanism_away_is_accepted(
        Entry $before,
        Entry $updated,
    ): void {
        $this->expectNotToPerformAssertions();

        $this->subject->assertKeepsUsed(
            $updated,
            $this->subject->allowedBy($before),
        );
    }

    /**
     * @return iterable<string, array{Entry, Entry}>
     */
    public static function acceptedChangeProvider(): iterable
    {
        yield 'removing a mechanism no node uses' => [
            self::settings(
                'PLAIN',
                'SCRAM-SHA-256',
            ),
            self::settings('scram-sha-256'),
        ];
        yield 'removing one while the mechanism a node used is already off' => [
            self::settings(
                'PLAIN',
                'CRAM-MD5',
            ),
            self::settings('PLAIN'),
        ];
        yield 'allowing a first mechanism' => [
            self::settings(),
            self::settings('PLAIN'),
        ];
        yield 'changing another entry' => [
            Entry::create(
                'cn=user,dc=foo,dc=bar',
                ['freeDSxAuthSaslMechanism' => 'SCRAM-SHA-256'],
            ),
            Entry::create('cn=user,dc=foo,dc=bar'),
        ];
    }

    private static function settings(string ...$mechanisms): Entry
    {
        return Entry::fromArray(
            ConfigDn::Auth->value,
            [
                'cn' => ['auth'],
                'freeDSxAuthSaslMechanism' => $mechanisms,
            ],
        );
    }
}
