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
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentity;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeIdentityTest extends TestCase
{
    public function test_it_reads_the_id_and_role_of_a_node_entry(): void
    {
        $identity = NodeIdentity::fromEntry(NodeFixture::entry(
            'Edge1',
            NodeRole::ReadOnly,
        ));

        self::assertSame(
            [
                'Edge1',
                NodeRole::ReadOnly,
            ],
            [
                $identity?->id->toString(),
                $identity?->role,
            ],
        );
    }

    #[DataProvider('incompleteEntryProvider')]
    public function test_an_entry_that_does_not_describe_a_node_has_no_identity(Entry $entry): void
    {
        self::assertNull(NodeIdentity::fromEntry($entry));
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function incompleteEntryProvider(): iterable
    {
        yield 'no entryUUID' => [NodeFixture::entry()->reset('entryUUID')];
        yield 'an unknown role' => [NodeFixture::entry()->set(
            'freeDSxNodeRole',
            'primary',
        )];
        yield 'no role' => [NodeFixture::entry()->reset('freeDSxNodeRole')];
    }

    public function test_the_same_registration_and_passwords_are_the_same_identity(): void
    {
        self::assertTrue($this->identityOf(NodeFixture::entry())->isSameAs($this->identityOf(NodeFixture::entry())));
    }

    public function test_the_order_of_the_passwords_does_not_matter(): void
    {
        $first = NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
            NodeFixture::UUID,
            '{SSHA}one',
            '{SSHA}two',
        );
        $second = NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
            NodeFixture::UUID,
            '{SSHA}two',
            '{SSHA}one',
        );

        self::assertTrue($this->identityOf($first)->isSameAs($this->identityOf($second)));
    }

    #[DataProvider('changedRegistrationProvider')]
    public function test_a_changed_registration_is_another_identity(Entry $changed): void
    {
        self::assertFalse($this->identityOf(NodeFixture::entry())->isSameAs($this->identityOf($changed)));
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function changedRegistrationProvider(): iterable
    {
        yield 'another password' => [NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
            NodeFixture::UUID,
            '{SSHA}another',
        )];
        yield 'a password added' => [NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
            NodeFixture::UUID,
            NodeFixture::PASSWORD_HASH,
            '{SSHA}another',
        )];
        yield 'no password' => [NodeFixture::entry()->reset('userPassword')];
        yield 'a password under an option' => [NodeFixture::entry()->add(
            'userPassword;x-rotated',
            '{SSHA}another',
        )];
        yield 're-registered under the same name' => [NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
            '0b1b4f1a-5f39-4c8e-9a7c-1d2e3f4a5b6c',
        )];
        yield 'another role' => [NodeFixture::entry(
            'edge1',
            NodeRole::ReadWrite,
        )];
    }

    private function identityOf(Entry $entry): NodeIdentity
    {
        $identity = NodeIdentity::fromEntry($entry);
        self::assertNotNull($identity);

        return $identity;
    }
}
