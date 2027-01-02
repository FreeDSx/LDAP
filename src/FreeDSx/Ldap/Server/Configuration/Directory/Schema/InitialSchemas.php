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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\SchemaParseException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\SchemaSourceInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\EntryName;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;

/**
 * The schema sets a server is configured to first store.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class InitialSchemas
{
    /**
     * @var list<SchemaSet>|null
     */
    private ?array $sets = null;

    /**
     * @param array<string, SchemaSourceInterface> $sources
     */
    public function __construct(
        private readonly array $sources,
        private readonly SchemaAssembly $assembly,
        private readonly ClockInterface $clock,
    ) {}

    /**
     * @return list<SchemaSet>
     *
     * @throws UnreadableEntryException when a source cannot be loaded
     */
    public function sets(): array
    {
        return $this->sets ??= $this->load();
    }

    /**
     * The schema these give, whatever the directory stores.
     *
     * @throws UnreadableEntryException when a set cannot be used
     */
    public function resolved(): ResolvedSchema
    {
        return new ResolvedSchema(
            $this->assembly->withNew($this->sets()),
            $this->clock->now(),
            fingerprint: SchemaFingerprint::of($this->sets()),
        );
    }

    /**
     * @return list<SchemaSet>
     *
     * @throws UnreadableEntryException
     */
    private function load(): array
    {
        $sets = [];

        foreach ($this->sources as $name => $source) {
            // A numeric name such as "1" arrives as an integer key.
            $name = (string) $name;

            try {
                $given = new SchemaSet(
                    $name,
                    $source->load(),
                );
                self::assertNotEmpty($given);
                $sets[] = self::asStored($given);
            } catch (SchemaParseException|InvalidArgumentException $e) {
                throw new UnreadableEntryException(
                    EntryName::toDn(
                        $name,
                        ConfigDn::Schemas,
                    ),
                    new InvalidArgumentException(
                        $e->getMessage(),
                        previous: $e,
                    ),
                );
            }
        }

        return $sets;
    }

    /**
     * A file that names its definitions in another way than the standard attributes reads as an empty schema.
     *
     * @throws InvalidArgumentException
     */
    private static function assertNotEmpty(SchemaSet $given): void
    {
        if ($given->all() === []) {
            throw new InvalidArgumentException('The schema defines no attribute type, object class or syntax.');
        }
    }

    /**
     * A definition built in PHP may read back from its entry as another one.
     *
     * @throws InvalidArgumentException when a definition does not read back
     */
    private static function asStored(SchemaSet $given): SchemaSet
    {
        $stored = SchemaEntry::read(SchemaEntry::build($given));

        // An entry leaves out matching rules, but one that was given is still refused.
        foreach ($given->definitions->getMatchingRules() as $rule) {
            $stored->definitions->addMatchingRule($rule);
        }

        return $stored;
    }
}
