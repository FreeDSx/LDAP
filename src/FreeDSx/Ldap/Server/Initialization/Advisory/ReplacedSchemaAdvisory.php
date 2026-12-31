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

namespace FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;

/**
 * A definition stored before a release came to ship its own keeps the shipped one from being used.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplacedSchemaAdvisory implements AdvisoryInterface
{
    public function __construct(private ResolvedSchema $schema) {}

    public function warnings(): array
    {
        return $this->schema->replaced === []
            ? []
            : [InitializationWarning::shippedSchemaReplaced(
                $this->schema->replaced,
                $this->schema->broken,
            )];
    }
}
