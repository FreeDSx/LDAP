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

namespace FreeDSx\Ldap\Schema;

use DateTimeImmutable;

/**
 * The schema a server runs on with the time it took that shape.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ResolvedSchema
{
    /**
     * @param list<string> $replaced The shipped definitions that stored ones are used in place of.
     * @param list<string> $broken The other shipped definitions that refer to one no longer there.
     * @param string $fingerprint Of the definitions it adds to the shipped ones.
     * @param bool $isStored False for configured definitions that the first start is yet to store.
     */
    public function __construct(
        public Schema $schema,
        public DateTimeImmutable $changedAt,
        public array $replaced = [],
        public array $broken = [],
        public string $fingerprint = '',
        public bool $isStored = true,
    ) {}
}
