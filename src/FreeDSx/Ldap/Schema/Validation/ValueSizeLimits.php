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

namespace FreeDSx\Ldap\Schema\Validation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;

/**
 * The bytes a value of each type may take: its type's own cap, or the server default when it declares none.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ValueSizeLimits
{
    private const MAX_REMEMBERED_TYPES = 1024;

    /**
     * Keyed on the base type, resolved on first use since the schema is fixed after startup.
     *
     * @var BoundedMemo<string, int>
     */
    private readonly BoundedMemo $limits;

    public function __construct(
        private readonly Schema $schema,
        private readonly int $defaultBytes,
    ) {
        $this->limits = new BoundedMemo(
            self::MAX_REMEMBERED_TYPES,
            MemoScope::Process,
            $this->resolve(...),
        );
    }

    /**
     * The limit for a description, the default for none, or 0 when its values may take any size.
     */
    public function of(?string $description): int
    {
        return $description === null
            ? $this->defaultBytes
            : $this->limits->for(Attribute::normalizeName($description));
    }

    private function resolve(string $type): int
    {
        return $this->schema->getAttributeType($type)?->maxValueBytes() ?? $this->defaultBytes;
    }
}
