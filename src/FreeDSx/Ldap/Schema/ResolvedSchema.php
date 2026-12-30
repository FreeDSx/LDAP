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
    public function __construct(
        public Schema $schema,
        public DateTimeImmutable $changedAt,
    ) {}
}
