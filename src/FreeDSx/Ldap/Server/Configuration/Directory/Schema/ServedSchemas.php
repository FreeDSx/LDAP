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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;

use function array_map;

/**
 * The schema to serve, from the stored sets or from the configured ones before a first start stores them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServedSchemas
{
    private ?ResolvedSchema $served = null;

    /**
     * @var list<array{string, array<string, list<string>>}>
     */
    private array $servedContent = [];

    public function __construct(
        private readonly StoredSchemas $stored,
        private readonly InitialSchemas $initial,
        private readonly SchemaAssembly $assembly,
        private readonly ClockInterface $clock,
    ) {}

    /**
     * Returns the same schema, with the time it changed, for as long as the sets stay the same.
     *
     * @throws UnreadableEntryException when a set cannot be used
     */
    public function read(): ResolvedSchema
    {
        // Read ahead of the sets because another server may store its own in between.
        $isInitialized = $this->stored->isInitialized();
        $sets = $this->stored->read();
        $isStored = $isInitialized || $sets !== [];

        if (!$isStored) {
            $sets = $this->initial->sets();
        }
        $content = self::contentOf($sets);

        if ($this->served?->isStored === $isStored && $content === $this->servedContent) {
            return $this->served;
        }
        $served = new ResolvedSchema(
            $isStored
                ? $this->assembly->withStored($sets)
                : $this->assembly->withNew($sets),
            $this->clock->now(),
            $this->assembly->replacedBy($sets),
            $this->assembly->brokenBy($sets),
            SchemaFingerprint::of($sets),
            $isStored,
        );
        $this->servedContent = $content;

        return $this->served = $served;
    }

    /**
     * The schema of a replica, or the last one it could use while it cannot use a set of its provider.
     */
    public function readOrLastUsable(): ResolvedSchema
    {
        try {
            return $this->read();
        } catch (UnreadableEntryException) {
            return $this->served ??= new ResolvedSchema(
                $this->assembly->shipped,
                $this->clock->now(),
                fingerprint: SchemaFingerprint::of([]),
            );
        }
    }

    /**
     * @param list<SchemaSet> $sets
     *
     * @return list<array{string, array<string, list<string>>}>
     */
    private static function contentOf(array $sets): array
    {
        return array_map(
            static fn(SchemaSet $set): array => [
                $set->name,
                $set->descriptions(),
            ],
            $sets,
        );
    }
}
