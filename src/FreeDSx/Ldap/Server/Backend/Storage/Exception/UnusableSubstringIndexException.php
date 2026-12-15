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

namespace FreeDSx\Ldap\Server\Backend\Storage\Exception;

use FreeDSx\Ldap\Exception\RuntimeException;

/**
 * Thrown when the configured substring index cannot be maintained, or cannot serve the database it is chosen for.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class UnusableSubstringIndexException extends RuntimeException {}
