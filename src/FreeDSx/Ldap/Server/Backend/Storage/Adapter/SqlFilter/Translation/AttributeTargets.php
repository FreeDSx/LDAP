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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use function count;

/**
 * Validated attribute names partitioned into sidecar, forward-linked, and back-link storage targets.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AttributeTargets
{
    /**
     * @param non-empty-list<string> $expanded
     * @param list<string> $sidecar
     * @param list<string> $forward
     * @param list<string> $backward
     */
    public function __construct(
        public ValidatedAttribute $attribute,
        public array $expanded,
        public array $sidecar,
        public array $forward,
        public array $backward,
    ) {}

    public function isSingle(): bool
    {
        return count($this->expanded) === 1;
    }

    /**
     * Whether every expanded target is stored solely in the sidecar index.
     *
     * @phpstan-assert-if-true non-empty-list<string> $this->sidecar
     */
    public function isSidecarOnly(): bool
    {
        return $this->sidecar !== []
            && $this->forward === []
            && $this->backward === [];
    }
}
