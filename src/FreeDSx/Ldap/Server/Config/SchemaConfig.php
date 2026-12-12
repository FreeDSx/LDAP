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

namespace FreeDSx\Ldap\Server\Config;

use DateTimeImmutable;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\SchemaParseException;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaLoadMode;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaSourceInterface;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Schema\Validation\SchemaReferenceValidator;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;

/**
 * The schema the server enforces and publishes, and where it is published.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SchemaConfig
{
    /**
     * What an attribute may hold when its type declares no cap of its own.
     */
    public const DEFAULT_MAX_ATTRIBUTE_VALUES = 10000;

    /**
     * Bytes a value may take when its type declares no cap of its own.
     */
    public const DEFAULT_MAX_VALUE_BYTES = 32_768;

    /**
     * Bytes an entry's attribute descriptions and values may take together, linked values aside.
     */
    public const DEFAULT_MAX_ENTRY_BYTES = 8_388_608;

    /**
     * Sources merge in order, so a later one overrides an earlier one on OID or name collision. Vendor extensions
     * an overriding definition omits are carried forward, so protections such as X-CONFIDENTIAL survive.
     *
     * @var list<SchemaSourceInterface>
     */
    private array $sources = [
        SchemaResource::Core,
        SchemaResource::Nis,
        SchemaResource::PasswordPolicy,
        SchemaResource::Config,
    ];

    private SchemaValidationMode $validationMode = SchemaValidationMode::Strict;

    private SchemaLoadMode $loadMode = SchemaLoadMode::Strict;

    private int $maxAttributeValues = self::DEFAULT_MAX_ATTRIBUTE_VALUES;

    private int $maxValueBytes = self::DEFAULT_MAX_VALUE_BYTES;

    private int $maxEntryBytes = self::DEFAULT_MAX_ENTRY_BYTES;

    private ?Schema $resolved = null;

    private DateTimeImmutable $changedAt;

    public function __construct(private readonly ClockInterface $clock = new SystemClock())
    {
        $this->changedAt = $this->clock->now();
    }

    /**
     * @return list<SchemaSourceInterface>
     */
    public function getSources(): array
    {
        return $this->sources;
    }

    /**
     * Replaces every source, including the ones shipped by default.
     */
    public function setSources(SchemaSourceInterface ...$sources): self
    {
        $this->sources = array_values($sources);
        $this->schemaChanged();

        return $this;
    }

    /**
     * Appends to the current sources, so the shipped ones do not have to be restated.
     */
    public function addSource(SchemaSourceInterface ...$sources): self
    {
        foreach ($sources as $source) {
            $this->sources[] = $source;
        }
        $this->schemaChanged();

        return $this;
    }

    /**
     * How strictly entries are validated against the schema on add and modify.
     */
    public function getValidationMode(): SchemaValidationMode
    {
        return $this->validationMode;
    }

    public function setValidationMode(SchemaValidationMode $mode): self
    {
        $this->validationMode = $mode;

        return $this;
    }

    /**
     * Whether a definition referencing something no source provides fails the load.
     */
    public function getLoadMode(): SchemaLoadMode
    {
        return $this->loadMode;
    }

    public function setLoadMode(SchemaLoadMode $mode): self
    {
        $this->loadMode = $mode;
        $this->schemaChanged();

        return $this;
    }

    /**
     * How many values an attribute may hold when its type declares no X-MAX-VALUES of its own.
     */
    public function getMaxAttributeValues(): int
    {
        return $this->maxAttributeValues;
    }

    /**
     * Zero lifts the cap, leaving only the types that declare one of their own bounded.
     */
    public function setMaxAttributeValues(int $maxAttributeValues): self
    {
        if ($maxAttributeValues < 0) {
            throw new InvalidArgumentException('The attribute value limit cannot be negative.');
        }
        $this->maxAttributeValues = $maxAttributeValues;

        return $this;
    }

    /**
     * How many bytes a value may take when its type declares no X-MAX-VALUE-BYTES of its own.
     */
    public function getMaxValueBytes(): int
    {
        return $this->maxValueBytes;
    }

    /**
     * Zero lifts the cap, leaving only the types that declare one of their own bounded.
     */
    public function setMaxValueBytes(int $maxValueBytes): self
    {
        if ($maxValueBytes < 0) {
            throw new InvalidArgumentException('The value size limit cannot be negative.');
        }
        $this->maxValueBytes = $maxValueBytes;

        return $this;
    }

    /**
     * How many bytes an entry's attribute descriptions and values may take together, linked values aside.
     */
    public function getMaxEntryBytes(): int
    {
        return $this->maxEntryBytes;
    }

    /**
     * Zero lifts the cap.
     */
    public function setMaxEntryBytes(int $maxEntryBytes): self
    {
        if ($maxEntryBytes < 0) {
            throw new InvalidArgumentException('The entry size limit cannot be negative.');
        }
        $this->maxEntryBytes = $maxEntryBytes;

        return $this;
    }

    /**
     * Merges every source into the schema the server runs on, reading each source once.
     *
     * @throws SchemaParseException
     */
    public function resolve(): Schema
    {
        return $this->resolved ??= $this->mergeSources();
    }

    /**
     * When the schema took its current shape, which the subschema entry publishes for clients caching it.
     */
    public function getChangedAt(): DateTimeImmutable
    {
        return $this->changedAt;
    }

    /**
     * Drops the merged schema so the next read rebuilds it, and records when its shape changed.
     */
    private function schemaChanged(): void
    {
        $this->resolved = null;
        $this->changedAt = $this->clock->now();
    }

    /**
     * @throws SchemaParseException
     */
    private function mergeSources(): Schema
    {
        $schema = new Schema();

        foreach ($this->sources as $source) {
            $schema = $schema->merge($source->load());
        }

        // References are checked here rather than per source, since a source may reference another source. The
        // merged schema stands alone, so there is nothing further to resolve against.
        (new SchemaReferenceValidator(new Schema()))->validate(
            $schema,
            $this->loadMode,
        );

        return $schema;
    }
}
