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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Credential\Nonce;

use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonces;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonceStore;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

use function strlen;

final class NodeNonceStoreTest extends TestCase
{
    use ServerContainerTrait;

    private NodeNonceStore $subject;

    protected function setUp(): void
    {
        $this->subject = $this->fromContainer(NodeNonceStore::class);
    }

    public function test_nothing_is_held_before_a_change_begins(): void
    {
        $this->assertHeld(
            null,
            null,
        );
    }

    public function test_a_change_under_way_keeps_its_nonce(): void
    {
        $nonce = $this->subject->pending();

        self::assertSame(
            32,
            strlen($nonce),
        );
        self::assertSame(
            $nonce,
            $this->subject->pending(),
        );
        $this->assertHeld(
            null,
            $nonce,
        );
    }

    public function test_a_promoted_nonce_stays_current_while_the_next_change_is_under_way(): void
    {
        $first = $this->subject->pending();
        $this->subject->promote($first);
        $this->assertHeld(
            $first,
            null,
        );

        $second = $this->subject->pending();

        self::assertNotSame(
            $first,
            $second,
        );
        $this->assertHeld(
            $first,
            $second,
        );
    }

    public function test_promoting_a_nonce_no_longer_pending_changes_nothing(): void
    {
        $first = $this->subject->pending();
        $this->subject->promote($first);
        $second = $this->subject->pending();

        self::assertFalse($this->subject->promote($first));
        $this->assertHeld(
            $first,
            $second,
        );
    }

    public function test_the_nonces_are_confidential_and_written_only_by_the_server(): void
    {
        $schema = SchemaResource::Config->load();

        foreach ([NodeNonceStore::CURRENT, NodeNonceStore::PENDING] as $attribute) {
            $type = $schema->getAttributeType($attribute);

            self::assertTrue($type?->isConfidential());
            self::assertTrue($type->noUserModification);
        }
    }

    private function assertHeld(
        ?string $current,
        ?string $pending,
    ): void {
        self::assertTrue($this->subject->read()->equals(new NodeNonces(
            $current,
            $pending,
        )));
    }
}
