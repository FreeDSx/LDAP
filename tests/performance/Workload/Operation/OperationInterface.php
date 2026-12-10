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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation;

use FreeDSx\Ldap\LdapClient;

/**
 * One load-test op, declaring what it needs and returns so the mix and the reports never keep their own lists.
 */
interface OperationInterface
{
    public static function name(): string;

    /**
     * @return list<OperationFlag>
     */
    public static function flags(): array;

    public static function create(OperationContext $context): self;

    /**
     * @return int Entries the op saw, which every op not meant to return any reports as none.
     */
    public function run(LdapClient $client): int;
}
