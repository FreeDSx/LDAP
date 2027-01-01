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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Schema;

use DateTimeImmutable;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Sync\Consumer\ChangeApplierInterface;
use FreeDSx\Ldap\Sync\Consumer\Schema\DataSyncSchema;
use FreeDSx\Ldap\Sync\Consumer\Schema\StoredSchemaApplier;
use PHPUnit\Framework\TestCase;

final class StoredSchemaApplierTest extends TestCase
{
    private ResolvedSchema $chosen;

    /**
     * @var list<ResolvedSchema> The schema of each applier built.
     */
    private array $built = [];

    /**
     * @var list<ResolvedSchema> The schema of each applier settled.
     */
    private array $settled = [];

    private StoredSchemaApplier $subject;

    protected function setUp(): void
    {
        $this->chosen = self::schema();
        $schema = $this->createStub(DataSyncSchema::class);
        $schema
            ->method('current')
            ->willReturnCallback(fn(): ResolvedSchema => $this->chosen);

        $this->subject = new StoredSchemaApplier(
            $schema,
            $this->applierFor(...),
        );
    }

    public function test_a_refresh_under_another_schema_uses_an_applier_built_for_it(): void
    {
        $first = $this->chosen;
        $this->subject->beginRefresh();
        $this->subject->settle();
        $this->chosen = self::schema();

        $this->subject->beginRefresh();
        $this->subject->settle();

        self::assertSame(
            [[$first, $this->chosen], [$first, $this->chosen]],
            [$this->built, $this->settled],
        );
    }

    public function test_a_refresh_under_the_same_schema_keeps_its_applier(): void
    {
        $this->subject->beginRefresh();
        $this->subject->beginRefresh();

        self::assertSame(
            [$this->chosen],
            $this->built,
        );
    }

    private static function schema(): ResolvedSchema
    {
        return new ResolvedSchema(
            new Schema(),
            new DateTimeImmutable('2027-01-01T10:00:00Z'),
        );
    }

    private function applierFor(ResolvedSchema $schema): ChangeApplierInterface
    {
        $this->built[] = $schema;

        $applier = $this->createStub(ChangeApplierInterface::class);
        $applier
            ->method('settle')
            ->willReturnCallback(function () use ($schema): void {
                $this->settled[] = $schema;
            });

        return $applier;
    }
}
