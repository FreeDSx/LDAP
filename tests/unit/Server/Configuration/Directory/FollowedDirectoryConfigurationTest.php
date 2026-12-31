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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class FollowedDirectoryConfigurationTest extends TestCase
{
    use ServerContainerTrait;

    private SchemaFingerprintStoreInterface&Stub $fingerprints;

    private FollowedConfigurationInterface $subject;

    protected function setUp(): void
    {
        $this->fingerprints = $this->createStub(SchemaFingerprintStoreInterface::class);
        $this->subject = $this->fromContainer(
            FollowedConfigurationInterface::class,
            [SchemaFingerprintStoreInterface::class => $this->fingerprints],
        );
    }

    #[DataProvider('storedProvider')]
    public function test_it_tells_the_stored_schema_from_another(
        ?string $stored,
        bool $isStored,
    ): void {
        $this->fingerprints
            ->method('holdSchemaFingerprint')
            ->willReturn($stored);

        self::assertSame(
            $isStored,
            $this->subject->isStoredSchema('served'),
        );
    }

    /**
     * @return array<string, array{?string, bool}>
     */
    public static function storedProvider(): array
    {
        return [
            'the served one' => [
                'served',
                true,
            ],
            'another one' => [
                'another',
                false,
            ],
            'none yet' => [
                null,
                true,
            ],
        ];
    }

    public function test_storage_that_cannot_be_reached_replaces_no_schema(): void
    {
        $this->fingerprints
            ->method('holdSchemaFingerprint')
            ->willThrowException(new StorageIoException('The read was not carried out.'));

        self::assertTrue($this->subject->isStoredSchema('served'));
    }
}
